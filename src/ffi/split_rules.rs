use std::ffi::{c_char, CStr};
use std::sync::{Arc, TryLockError};

use crate::config::{logbuf::set_error_quiet, push_log, set_last_error, LOG_INFO};
use crate::ghost_lane::{ExecutablePaths, GhostLaneDriver};
use crate::router::{SplitMode, SplitRouter, UserspaceRules};

use super::{ffi_boundary, wfp_stats, ENGINE, ENGINE_TRANSITION, ROUTER};

const INVALID_INPUT: i32 = -1;
const INCLUDE_CONFLICT: i32 = -2;
const UNSUPPORTED_BACKEND: i32 = -3;
const DRIVER_ERROR: i32 = -4;
const BUSY: i32 = -5;
const INTERNAL_ERROR: i32 = -6;

struct RuleError(i32, String);

fn lock_error<T>(error: TryLockError<T>) -> RuleError {
    match error {
        TryLockError::WouldBlock => RuleError(
            BUSY,
            "Zeltun is applying another engine change. Retry the split rule update.".into(),
        ),
        TryLockError::Poisoned(_) => RuleError(
            INTERNAL_ERROR,
            "Zeltun split rule state is unavailable after an internal error.".into(),
        ),
    }
}

pub(super) struct SplitRulesEx {
    pub(super) userspace: UserspaceRules,
    pub(super) ghost_paths: ExecutablePaths,
}

impl SplitRulesEx {
    fn parse(
        mode: u8,
        userspace_apps: &str,
        ghost_lane_apps: &str,
        allow_ghost_paths: bool,
    ) -> Result<Self, RuleError> {
        if mode > SplitMode::Exclude as u8 {
            return Err(RuleError(
                INVALID_INPUT,
                format!(
                    "Invalid split mode {mode}. Expected Global (0), Include (1), or Exclude (2)."
                ),
            ));
        }
        let mode = SplitMode::from(mode);
        let has_ghost_paths = ghost_lane_apps
            .split([';', '\n', '\r'])
            .any(|path| !path.trim().is_empty());
        if has_ghost_paths && mode == SplitMode::Include {
            return Err(RuleError(INCLUDE_CONFLICT, "Include mode requires an empty Ghost Lane list. Kernel exclusions require Global or Exclude mode.".into()));
        }
        if has_ghost_paths && !allow_ghost_paths {
            return Err(RuleError(UNSUPPORTED_BACKEND, "Ghost Lane paths require a Ghost Lane session. The active Wintun session has Ghost Lane disabled.".into()));
        }
        Ok(Self {
            userspace: UserspaceRules::from_hybrid_csv(mode, userspace_apps),
            ghost_paths: GhostLaneDriver::resolve_paths(ghost_lane_apps)
                .map_err(|error| RuleError(INVALID_INPUT, error))?,
        })
    }

    pub(super) fn log(&self, action: &str) {
        log_rules(action, self.userspace.len(), self.ghost_paths.len());
    }
}

fn log_rules(action: &str, userspace: usize, ghost_lane: usize) {
    push_log(
        LOG_INFO,
        format!("Split rules {action}: userspace={userspace}, Ghost Lane={ghost_lane}"),
    );
}

unsafe fn read_list<'a>(input: *const c_char, name: &str) -> Result<&'a str, RuleError> {
    if input.is_null() {
        return Ok("");
    }
    unsafe { CStr::from_ptr(input) }.to_str().map_err(|_| {
        RuleError(
            INVALID_INPUT,
            format!("{name} must be a NUL-terminated UTF-8 string"),
        )
    })
}

fn apply_split_rules(
    mode: u8,
    userspace_apps: &str,
    ghost_lane_apps: &str,
) -> Result<(&'static str, usize, usize), RuleError> {
    let mut transition = ENGINE_TRANSITION.try_lock().map_err(lock_error)?;
    if wfp_stats().is_some() {
        return Err(RuleError(UNSUPPORTED_BACKEND, "Live split rules require Wintun. Restart the WFP TCP backend to change its application list.".into()));
    }
    let mut engine = ENGINE.try_lock().map_err(lock_error)?;
    let mut rules = SplitRulesEx::parse(
        mode,
        userspace_apps,
        ghost_lane_apps,
        engine
            .as_ref()
            .map_or(true, |engine| engine.has_ghost_lane()),
    )?;
    if engine
        .as_ref()
        .is_some_and(|engine| !engine.has_ghost_lane())
    {
        rules.userspace.use_legacy_path_matching();
    }
    let userspace_count = rules.userspace.len();
    let ghost_count = rules.ghost_paths.len();
    let action = if let Some(engine) = engine.as_mut() {
        let router = ROUTER.get_or_init(|| Arc::new(SplitRouter::new(SplitMode::Global, &[])));
        engine
            .set_hybrid_rules(router, rules.userspace, rules.ghost_paths)
            .map_err(|error| RuleError(DRIVER_ERROR, error))?;
        "applied"
    } else {
        *transition = Some(rules);
        "staged for the next Wintun start"
    };
    Ok((action, userspace_count, ghost_count))
}

/// Both non-null pointers must reference readable NUL-terminated UTF-8 data.
#[no_mangle]
pub extern "C" fn zeltun_set_split_rules_ex(
    mode: u8,
    userspace_apps: *const c_char,
    ghost_lane_apps: *const c_char,
) -> i32 {
    ffi_boundary(INTERNAL_ERROR, || {
        let result = (|| {
            let userspace = unsafe { read_list(userspace_apps, "userspace_apps") }?;
            let ghost_lane = unsafe { read_list(ghost_lane_apps, "ghost_lane_apps") }?;
            apply_split_rules(mode, userspace, ghost_lane)
        })();
        match result {
            Ok((action, userspace, ghost_lane)) => {
                log_rules(action, userspace, ghost_lane);
                0
            }
            Err(RuleError(BUSY, message)) => {
                set_error_quiet(&message);
                BUSY
            }
            Err(RuleError(code, message)) => {
                set_last_error(message);
                code
            }
        }
    })
}
