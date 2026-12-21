//! Timers and credit (SPEC 6.4): idle allowance, hard stop, minutes worked. Pure functions of
//! the clock so tests can drive them with any time.

use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

/// What `session.json` keeps (no keys): survives locks and restarts until the hard stop.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    /// First `open` granted in this 24-hour window (SPEC 6.4), Unix ms.
    pub first_open: Option<u64>,
    /// Minutes worked since the first open.
    pub worked: u64,
    /// Last work moment, Unix ms.
    pub last_work: u64,
    /// The minute (Unix ms / 60000) last counted as worked.
    pub last_minute: u64,
    /// Allowance cap, seconds.
    pub cap: u64,
    /// Allowance base, seconds.
    pub base: u64,
    /// Seconds added per minute worked.
    pub rate: u64,
    /// Place of the last open.
    pub place: Option<String>,
    /// Why the session last locked.
    pub lock_reason: Option<String>,
    /// The session state the phone last heard (`open`, `waiting`, `locked`), so that a daemon
    /// started after one whose last status failed tells the phone the session is Locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub told: Option<String>,
}

/// A status goes out while Open when the lock deadline moved this much later than the one the
/// last status told the phone (SPEC 6.6): work moves it on all the time, and the phone counts
/// down from the last `left` it heard.
pub const DEADLINE_LATER_MS: u64 = 2 * 60_000;

/// ... or this much earlier: a wall clock set back (less than the minute that locks). The
/// allowance itself never shrinks while Open.
pub const DEADLINE_EARLIER_MS: u64 = 60_000;

/// At most one status for a moved deadline in this time, sent or failed.
pub const DEADLINE_STATUS_EVERY_MS: u64 = 2 * 60_000;

/// Whether the lock deadline moved enough to tell the phone at `now`. `deadline` is the
/// session's lock deadline now (`None` unless Open), `told` the one the last status implied
/// (its time plus its `left`, capped by its `stop`; `None` when it said Locked), `last` when
/// the last status for a moved deadline was tried.
pub fn deadline_moved(now: u64, deadline: Option<u64>, told: Option<u64>, last: u64) -> bool {
    let (Some(deadline), Some(told)) = (deadline, told) else {
        return false;
    };
    let moved = deadline.saturating_sub(told) >= DEADLINE_LATER_MS
        || told.saturating_sub(deadline) >= DEADLINE_EARLIER_MS;
    moved && now.saturating_sub(last) >= DEADLINE_STATUS_EVERY_MS
}

/// The machine is active while its last work moment is less than this old (SPEC 6.4): `sealctl
/// status` and the phone then say "active" instead of counting down an allowance that every
/// sample with input fills up again. Eight 15-second samples, and the same as
/// [`DEADLINE_STATUS_EVERY_MS`], so continuous work needs no more statuses than it sends now.
pub const ACTIVE_MS: u64 = 2 * 60_000;

/// At most one status in this time for each reason of the activity rule ([`activity_status`]),
/// sent or failed.
pub const ACTIVITY_STATUS_EVERY_MS: u64 = 2 * 60_000;

/// Whether a machine whose last work moment is `last_work` is active at `now`.
pub fn is_active(now: u64, last_work: u64) -> bool {
    now.saturating_sub(last_work) < ACTIVE_MS
}

/// What the last status told the phone of the work: the last work moment it implied (its time
/// minus its `idle`), and whether it said the machine was active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToldWork {
    pub at: u64,
    pub active: bool,
}

impl ToldWork {
    /// What a status made at `time` with `idle` seconds since the last work tells the phone.
    pub fn of(time: u64, idle: u64) -> ToldWork {
        let ms = idle.saturating_mul(1000);
        ToldWork {
            at: time.saturating_sub(ms),
            active: ms < ACTIVE_MS,
        }
    }
}

/// Why a status about the machine's activity is due (SPEC 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    /// The last status said active, and the machine has gone idle since.
    Idle,
    /// The last status said active, its 2 minutes are over and the machine is still active:
    /// the phone hears it again before its "active" runs out.
    StillActive,
    /// The last status said idle, and the machine is active again.
    Resumed,
}

/// When a status for each [`Activity`] was last tried, Unix ms.
#[derive(Debug, Clone, Copy, Default)]
pub struct ActivityTried {
    pub idle: u64,
    pub still_active: u64,
    pub resumed: u64,
}

/// Whether a status is due at `now` because the machine went from active to idle or back, or
/// stays active past what the phone last heard. `last_work` is the session's last work moment
/// (`None` unless Open), `told` what the last status said ([`ToldWork`]; `None` when it said
/// Locked or came from before this daemon), and `tried` when a status for each reason was last
/// tried; each goes out at most once every 2 minutes ([`ACTIVITY_STATUS_EVERY_MS`]).
///
/// Work makes the first two follow each other at that pace anyway: `Idle` needs 2 minutes
/// without work after a status that said active, and `Resumed` work after a status that said
/// idle. So each goes out at the first sample that sees it. The phone shows "active" for up to
/// a minute past the 2 minutes of the last active status, so a `StillActive` comes in time.
pub fn activity_status(
    now: u64,
    last_work: Option<u64>,
    told: Option<ToldWork>,
    tried: ActivityTried,
) -> Option<Activity> {
    let (Some(work), Some(told)) = (last_work, told) else {
        return None;
    };
    let (why, last) = match (told.active, is_active(now, work)) {
        (true, false) => (Activity::Idle, tried.idle),
        (true, true) if now.saturating_sub(told.at) >= ACTIVE_MS => {
            (Activity::StillActive, tried.still_active)
        }
        (false, true) => (Activity::Resumed, tried.resumed),
        _ => return None,
    };
    (now.saturating_sub(last) >= ACTIVITY_STATUS_EVERY_MS).then_some(why)
}

/// `min(cap, base + rate × minutes worked)`, in seconds.
pub fn idle_allowance(cap: u64, base: u64, rate: u64, worked: u64) -> u64 {
    cap.min(base.saturating_add(rate.saturating_mul(worked)))
}

/// How long after its first granted `open` a session stops, whatever the work (SPEC 6.4).
pub const HARD_STOP_AFTER_MS: u64 = 24 * 3_600_000;

/// The hard stop for a session first opened at `first_open` (Unix ms): 24 hours later
/// ([`HARD_STOP_AFTER_MS`]), whatever the local time or the time zone.
pub fn hard_stop(first_open: u64) -> u64 {
    first_open.saturating_add(HARD_STOP_AFTER_MS)
}

/// `HH:MM` of a Unix ms time, local.
pub fn hhmm(ms: u64) -> String {
    crate::clock::from_ms(ms)
        .map(|t| t.to_zoned(TimeZone::system()).strftime("%H:%M").to_string())
        .unwrap_or_default()
}

/// The hard stop `stop` as `sealctl status` shows it at `now` (Unix ms), local: `09:15` when it
/// is today, else `tomorrow 09:15`.
pub fn stop_time(stop: u64, now: u64) -> String {
    stop_time_in(stop, now, &TimeZone::system())
}

/// [`stop_time`] in the time zone `tz`.
fn stop_time_in(stop: u64, now: u64, tz: &TimeZone) -> String {
    let local = |ms| crate::clock::from_ms(ms).map(|t| t.to_zoned(tz.clone()));
    let (Some(stop), Some(now)) = (local(stop), local(now)) else {
        return String::new();
    };
    let format = if stop.date() <= now.date() {
        "%H:%M"
    } else if now.date().tomorrow().is_ok_and(|d| d == stop.date()) {
        "tomorrow %H:%M"
    } else {
        // 24 hours can reach past tomorrow: opened just before a 23-hour day (clocks forward)
        "%-d %b %H:%M"
    };
    stop.strftime(format).to_string()
}

/// RFC 3339 with offset.
pub fn rfc3339(ms: u64) -> String {
    crate::clock::from_ms(ms)
        .map(crate::clock::local_rfc3339)
        .unwrap_or_default()
}

/// `3 h 12 min`, `30 min`, `45 s`.
pub fn duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s => {
            let m = (s % 3600) / 60;
            if m == 0 {
                format!("{} h", s / 3600)
            } else {
                format!("{} h {m} min", s / 3600)
            }
        }
    }
}

impl Saved {
    /// Counts the minute of `now` as worked (once per minute).
    pub fn work(&mut self, now: u64) {
        let minute = now / 60_000;
        if minute != self.last_minute {
            self.last_minute = minute;
            self.worked += 1;
        }
        self.last_work = now;
    }

    /// Seconds of idle allowance left at `now`.
    pub fn left(&self, now: u64) -> u64 {
        self.allowance().saturating_sub(self.idle(now))
    }

    /// The idle allowance now, seconds.
    pub fn allowance(&self) -> u64 {
        idle_allowance(self.cap, self.base, self.rate, self.worked)
    }

    /// Seconds since the last work moment at `now`.
    pub fn idle(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_work) / 1000
    }

    /// When the session locks unless more work comes, Unix ms: the last work moment plus the
    /// idle allowance, or the hard stop when that comes first.
    pub fn deadline(&self) -> u64 {
        let idle = self
            .last_work
            .saturating_add(self.allowance().saturating_mul(1000));
        self.first_open.map_or(idle, |f| idle.min(hard_stop(f)))
    }

    /// Past the hard stop at `now`?
    pub fn past_hard_stop(&self, now: u64) -> bool {
        self.first_open.is_some_and(|f| now >= hard_stop(f))
    }

    /// Resets the credit (at the hard stop).
    pub fn reset_credit(&mut self) {
        self.first_open = None;
        self.worked = 0;
        self.last_minute = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowance() {
        // trusted place: 30 min + 2 min per minute worked, cap 4 h
        assert_eq!(idle_allowance(14_400, 1_800, 120, 0), 1_800);
        assert_eq!(idle_allowance(14_400, 1_800, 120, 60), 9_000);
        assert_eq!(idle_allowance(14_400, 1_800, 120, 600), 14_400);
        // other place: 10 min flat
        assert_eq!(idle_allowance(600, 600, 0, 300), 600);
    }

    #[test]
    fn idle_and_credit_with_a_fake_clock() {
        let t0 = 1_800_000_000_000u64;
        let mut s = Saved {
            first_open: Some(t0),
            cap: 14_400,
            base: 1_800,
            rate: 120,
            ..Saved::default()
        };
        s.work(t0);
        assert_eq!(s.worked, 1);
        s.work(t0 + 1_000); // same minute
        assert_eq!(s.worked, 1);
        for m in 1..=59 {
            s.work(t0 + m * 60_000);
        }
        assert_eq!(s.worked, 60);
        let last = s.last_work;
        // allowance 1800 + 120*60 = 9000 s
        assert_eq!(s.left(last), 9_000);
        assert_eq!(s.left(last + 8_999_000), 1);
        assert_eq!(s.left(last + 9_000_000), 0);
        // a lock keeps the credit; the hard stop resets it
        s.reset_credit();
        assert_eq!(s.worked, 0);
        assert!(s.first_open.is_none());
    }

    #[test]
    fn a_moved_deadline_is_told_by_two_minutes_later_or_one_earlier() {
        let now = 1_800_000_000_000u64;
        let told = now + 1_800_000;
        let last = now - 10 * 60_000;
        let moved = |d: u64, last: u64| deadline_moved(now, Some(d), Some(told), last);
        // later: 1:59 is not enough, 2:00 is
        assert!(!moved(told + 119_000, last));
        assert!(moved(told + 120_000, last));
        // not moved at all
        assert!(!moved(told, last));
        // at most once every 2 minutes for this reason
        assert!(!moved(told + 600_000, now - 119_000));
        assert!(moved(told + 600_000, now - 120_000));
        // earlier: 59 s is not enough, a minute is
        assert!(!moved(told - 59_000, last));
        assert!(moved(told - 60_000, last));
        assert!(!moved(told - 600_000, now - 60_000));
        // Locked: no deadline; the last status said Locked: nothing to compare
        assert!(!deadline_moved(now, None, Some(told), last));
        assert!(!deadline_moved(now, Some(told + 600_000), None, last));
        // the first status for a moved deadline after the daemon started
        assert!(deadline_moved(now, Some(told + 600_000), Some(told), 0));
    }

    #[test]
    fn active_means_work_in_the_last_two_minutes() {
        let w = 1_800_000_000_000u64;
        assert!(is_active(w, w));
        assert!(is_active(w + 119_999, w));
        assert!(!is_active(w + 120_000, w));
        // a clock set back is not "idle"
        assert!(is_active(w - 60_000, w));
        // what a status tells the phone
        assert_eq!(ToldWork::of(w, 0), ToldWork { at: w, active: true });
        assert_eq!(
            ToldWork::of(w, 119),
            ToldWork {
                at: w - 119_000,
                active: true
            }
        );
        assert_eq!(
            ToldWork::of(w, 120),
            ToldWork {
                at: w - 120_000,
                active: false
            }
        );
    }

    #[test]
    fn a_status_goes_out_when_the_machine_goes_idle_and_when_it_is_back() {
        let w = 1_800_000_000_000u64;
        let never = ActivityTried::default();
        let due = |now: u64, work: u64, told: ToldWork, tried: ActivityTried| {
            activity_status(now, Some(work), Some(told), tried)
        };
        let active = ToldWork { at: w, active: true };
        // told active at `w`, still working: nothing for 2 minutes, then again
        assert_eq!(due(w + 105_000, w + 105_000, active, never), None);
        assert_eq!(due(w + 119_000, w + 105_000, active, never), None);
        assert_eq!(
            due(w + 120_000, w + 105_000, active, never),
            Some(Activity::StillActive)
        );
        // no work for 2 minutes: idle, at the first sample that sees it
        assert_eq!(due(w + 119_000, w, active, never), None);
        assert_eq!(due(w + 120_000, w, active, never), Some(Activity::Idle));
        // also 15 s after a status that said active again (work 105 s before it)
        let again = ToldWork {
            at: w + 15_000,
            active: true,
        };
        let still = ActivityTried {
            still_active: w + 120_000,
            ..never
        };
        assert_eq!(due(w + 135_000, w + 15_000, again, still), Some(Activity::Idle));
        // each at most once every 2 minutes
        let tried = ActivityTried {
            idle: w + 1_000,
            still_active: w + 1_000,
            resumed: 0,
        };
        assert_eq!(due(w + 120_000, w, active, tried), None);
        assert_eq!(due(w + 121_000, w, active, tried), Some(Activity::Idle));
        assert_eq!(due(w + 120_000, w + 120_000, active, tried), None);
        assert_eq!(
            due(w + 121_000, w + 120_000, active, tried),
            Some(Activity::StillActive)
        );
        // told idle: nothing while it stays idle
        let idle = ToldWork { at: w, active: false };
        assert_eq!(due(w + 600_000, w, idle, never), None);
        // work again: at the first sample that sees it
        assert_eq!(
            due(w + 615_000, w + 615_000, idle, never),
            Some(Activity::Resumed)
        );
        let resumed = ActivityTried {
            resumed: w + 500_000,
            ..never
        };
        assert_eq!(due(w + 615_000, w + 615_000, idle, resumed), None);
        // Locked, or nothing told yet: nothing
        assert_eq!(activity_status(w, None, Some(active), never), None);
        assert_eq!(activity_status(w + 600_000, Some(w), None, never), None);
    }

    #[test]
    fn the_deadline_is_the_last_work_plus_the_allowance_or_the_hard_stop() {
        let t0 = 1_800_000_000_000u64;
        let mut s = Saved {
            first_open: Some(t0),
            cap: 14_400,
            base: 1_800,
            rate: 120,
            ..Saved::default()
        };
        s.work(t0);
        // 1,800 s + 120 s for the minute of the open
        assert_eq!(s.deadline(), t0 + 1_920_000);
        // it agrees with `left` at any time before it
        for idle in [0, 15_000, 600_000] {
            assert_eq!(t0 + idle + s.left(t0 + idle) * 1000, s.deadline());
        }
        // close to the hard stop, the hard stop
        let stop = hard_stop(t0);
        s.last_work = stop - 60_000;
        assert_eq!(s.deadline(), stop);
    }

    #[test]
    fn the_hard_stop_is_24_hours_after_the_first_open() {
        let t0 = 1_800_000_000_000u64;
        assert_eq!(hard_stop(t0), t0 + 86_400_000);
        let mut s = Saved {
            first_open: Some(t0),
            ..Saved::default()
        };
        assert!(!s.past_hard_stop(t0));
        assert!(!s.past_hard_stop(t0 + 86_400_000 - 1));
        assert!(s.past_hard_stop(t0 + 86_400_000));
        // work does not move it
        s.work(t0 + 80_000_000);
        assert!(s.past_hard_stop(t0 + 86_400_000));
        // no window, no stop
        s.reset_credit();
        assert!(!s.past_hard_stop(t0 + 86_400_000));
    }

    #[test]
    fn the_stop_is_shown_with_its_day_unless_it_is_today() {
        // Europe/Warsaw as a POSIX rule, so the test runs without a time zone database
        let warsaw = TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        let ms = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_millisecond() as u64;
        let show = |stop: u64, now: &str| stop_time_in(stop, ms(now), &warsaw);
        // first opened at 09:15 CET
        let stop = hard_stop(ms("2027-01-15T08:15:00Z"));
        assert_eq!(show(stop, "2027-01-15T08:15:00Z"), "tomorrow 09:15");
        // 23:59, then midnight
        assert_eq!(show(stop, "2027-01-15T22:59:59Z"), "tomorrow 09:15");
        assert_eq!(show(stop, "2027-01-15T23:00:00Z"), "09:15");
        assert_eq!(show(stop, "2027-01-16T08:14:00Z"), "09:15");
        // midnight itself belongs to the next day
        let midnight = hard_stop(ms("2027-01-14T23:00:00Z"));
        assert_eq!(show(midnight, "2027-01-15T22:00:00Z"), "tomorrow 00:00");
        // just past the stop, before the daemon's next sample
        assert_eq!(show(midnight - 1, "2027-01-15T23:00:05Z"), "23:59");
        // clocks forward: 24 hours are 25 on the clock face
        let spring = hard_stop(ms("2027-03-27T20:00:00Z"));
        assert_eq!(show(spring, "2027-03-27T20:00:00Z"), "tomorrow 22:00");
        // opened at 23:30 before that 23-hour day: past tomorrow, so the date
        let late = hard_stop(ms("2027-03-27T22:30:00Z"));
        assert_eq!(show(late, "2027-03-27T22:30:00Z"), "29 Mar 00:30");
        assert_eq!(show(late, "2027-03-28T10:00:00Z"), "tomorrow 00:30");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(1800), "30 min");
        assert_eq!(duration(11_520), "3 h 12 min");
        assert_eq!(duration(7200), "2 h");
    }
}
