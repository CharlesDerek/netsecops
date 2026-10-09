//! Bounded, classified retry decisions.

use std::time::Duration;

use rand::Rng;

use crate::job::FailureCategory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub maximum_retries: u32,
    pub initial_backoff: Duration,
    pub maximum_backoff: Duration,
    pub jitter: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    RetryAfter(Duration),
    PermanentlyFailed,
    AwaitManualRetry,
}

impl RetryPolicy {
    pub fn decide(&self, category: FailureCategory, retries_used: u32) -> RetryDecision {
        if category == FailureCategory::UserCancelled {
            return RetryDecision::PermanentlyFailed;
        }
        if !is_automatically_recoverable(category) {
            return RetryDecision::AwaitManualRetry;
        }
        if retries_used >= self.maximum_retries {
            return RetryDecision::PermanentlyFailed;
        }
        let exponent = retries_used.min(31);
        let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
        let base = self
            .initial_backoff
            .saturating_mul(multiplier)
            .min(self.maximum_backoff);
        let delay = if self.jitter && !base.is_zero() {
            let lower = base.as_millis() / 2;
            let upper = base.as_millis();
            let milliseconds = rand::thread_rng().gen_range(lower..=upper);
            Duration::from_millis(milliseconds.try_into().unwrap_or(u64::MAX))
        } else {
            base
        };
        RetryDecision::RetryAfter(delay)
    }
}

pub fn is_automatically_recoverable(category: FailureCategory) -> bool {
    matches!(
        category,
        FailureCategory::TemporaryNetworkFailure
            | FailureCategory::InterfaceUnavailable
            | FailureCategory::GatewayUnavailable
            | FailureCategory::DnsFailure
            | FailureCategory::NmapExecutionFailure
            | FailureCategory::NmapTimeout
            | FailureCategory::DatabaseBusy
            | FailureCategory::ProcessUnexpectedlyExited
            | FailureCategory::DaemonRestarted
            | FailureCategory::SystemSuspended
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(maximum_retries: u32) -> RetryPolicy {
        RetryPolicy {
            maximum_retries,
            initial_backoff: Duration::from_secs(10),
            maximum_backoff: Duration::from_secs(300),
            jitter: false,
        }
    }

    #[test]
    fn backoff_is_exponential_and_bounded() {
        let policy = policy(10);
        assert_eq!(
            policy.decide(FailureCategory::NmapTimeout, 0),
            RetryDecision::RetryAfter(Duration::from_secs(10))
        );
        assert_eq!(
            policy.decide(FailureCategory::NmapTimeout, 5),
            RetryDecision::RetryAfter(Duration::from_secs(300))
        );
    }

    #[test]
    fn retry_limit_prevents_infinite_loops() {
        assert_eq!(
            policy(4).decide(FailureCategory::TemporaryNetworkFailure, 4),
            RetryDecision::PermanentlyFailed
        );
    }

    #[test]
    fn configuration_and_permission_failures_require_manual_action() {
        assert_eq!(
            policy(4).decide(FailureCategory::PermissionFailure, 0),
            RetryDecision::AwaitManualRetry
        );
        assert_eq!(
            policy(4).decide(FailureCategory::ConfigurationError, 0),
            RetryDecision::AwaitManualRetry
        );
    }
}
