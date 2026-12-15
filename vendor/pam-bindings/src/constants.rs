use libc::{c_int, c_uint};

// TODO: Import constants from C header file at compile time.

pub type PamFlag = c_uint;
pub type PamItemType = c_int;
pub type PamMessageStyle = c_int;

// The Linux-PAM flags
// see /usr/include/security/_pam_types.h
#[cfg(not(target_os = "macos"))]
mod flags {
    use super::PamFlag;
    pub const PAM_SILENT: PamFlag = 0x8000;
    pub const PAM_DISALLOW_NULL_AUTHTOK: PamFlag = 0x0001;
    pub const PAM_ESTABLISH_CRED: PamFlag = 0x0002;
    pub const PAM_DELETE_CRED: PamFlag = 0x0004;
    pub const PAM_REINITIALIZE_CRED: PamFlag = 0x0008;
    pub const PAM_REFRESH_CRED: PamFlag = 0x0010;
    pub const PAM_CHANGE_EXPIRED_AUTHTOK: PamFlag = 0x0020;
}

// The OpenPAM flags used by macOS
// see <security/pam_constants.h> in the macOS SDK
#[cfg(target_os = "macos")]
mod flags {
    use super::PamFlag;
    pub const PAM_SILENT: PamFlag = 0x8000_0000;
    pub const PAM_DISALLOW_NULL_AUTHTOK: PamFlag = 0x1;
    pub const PAM_ESTABLISH_CRED: PamFlag = 0x1;
    pub const PAM_DELETE_CRED: PamFlag = 0x2;
    pub const PAM_REINITIALIZE_CRED: PamFlag = 0x4;
    pub const PAM_REFRESH_CRED: PamFlag = 0x8;
    pub const PAM_CHANGE_EXPIRED_AUTHTOK: PamFlag = 0x4;
}

pub use flags::*;

// Message styles (identical in Linux-PAM and OpenPAM; the last two are Linux-PAM only)
pub const PAM_PROMPT_ECHO_OFF: PamMessageStyle = 1;
pub const PAM_PROMPT_ECHO_ON: PamMessageStyle = 2;
pub const PAM_ERROR_MSG: PamMessageStyle = 3;
pub const PAM_TEXT_INFO: PamMessageStyle = 4;
/// yes/no/maybe conditionals
pub const PAM_RADIO_TYPE: PamMessageStyle = 5;
pub const PAM_BINARY_PROMPT: PamMessageStyle = 7;

// The Linux-PAM return values
// see /usr/include/security/_pam_types.h
#[cfg(not(target_os = "macos"))]
#[allow(non_camel_case_types, dead_code)]
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub enum PamResultCode {
    PAM_SUCCESS = 0,
    PAM_OPEN_ERR = 1,
    PAM_SYMBOL_ERR = 2,
    PAM_SERVICE_ERR = 3,
    PAM_SYSTEM_ERR = 4,
    PAM_BUF_ERR = 5,
    PAM_PERM_DENIED = 6,
    PAM_AUTH_ERR = 7,
    PAM_CRED_INSUFFICIENT = 8,
    PAM_AUTHINFO_UNAVAIL = 9,
    PAM_USER_UNKNOWN = 10,
    PAM_MAXTRIES = 11,
    PAM_NEW_AUTHTOK_REQD = 12,
    PAM_ACCT_EXPIRED = 13,
    PAM_SESSION_ERR = 14,
    PAM_CRED_UNAVAIL = 15,
    PAM_CRED_EXPIRED = 16,
    PAM_CRED_ERR = 17,
    PAM_NO_MODULE_DATA = 18,
    PAM_CONV_ERR = 19,
    PAM_AUTHTOK_ERR = 20,
    PAM_AUTHTOK_RECOVERY_ERR = 21,
    PAM_AUTHTOK_LOCK_BUSY = 22,
    PAM_AUTHTOK_DISABLE_AGING = 23,
    PAM_TRY_AGAIN = 24,
    PAM_IGNORE = 25,
    PAM_ABORT = 26,
    PAM_AUTHTOK_EXPIRED = 27,
    PAM_MODULE_UNKNOWN = 28,
    PAM_BAD_ITEM = 29,
    PAM_CONV_AGAIN = 30,
    PAM_INCOMPLETE = 31,
}

// The OpenPAM return values used by macOS
// see <security/pam_constants.h> in the macOS SDK.
// Every value libpam can hand back is listed, so that a code returned through
// an `extern "C"` declaration is always a valid variant.
#[cfg(target_os = "macos")]
#[allow(non_camel_case_types, dead_code)]
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub enum PamResultCode {
    PAM_SUCCESS = 0,
    PAM_OPEN_ERR = 1,
    PAM_SYMBOL_ERR = 2,
    PAM_SERVICE_ERR = 3,
    PAM_SYSTEM_ERR = 4,
    PAM_BUF_ERR = 5,
    PAM_CONV_ERR = 6,
    PAM_PERM_DENIED = 7,
    PAM_MAXTRIES = 8,
    PAM_AUTH_ERR = 9,
    PAM_NEW_AUTHTOK_REQD = 10,
    PAM_CRED_INSUFFICIENT = 11,
    PAM_AUTHINFO_UNAVAIL = 12,
    PAM_USER_UNKNOWN = 13,
    PAM_CRED_UNAVAIL = 14,
    PAM_CRED_EXPIRED = 15,
    PAM_CRED_ERR = 16,
    PAM_ACCT_EXPIRED = 17,
    PAM_AUTHTOK_EXPIRED = 18,
    PAM_SESSION_ERR = 19,
    PAM_AUTHTOK_ERR = 20,
    PAM_AUTHTOK_RECOVERY_ERR = 21,
    PAM_AUTHTOK_LOCK_BUSY = 22,
    PAM_AUTHTOK_DISABLE_AGING = 23,
    PAM_NO_MODULE_DATA = 24,
    PAM_IGNORE = 25,
    PAM_ABORT = 26,
    PAM_TRY_AGAIN = 27,
    PAM_MODULE_UNKNOWN = 28,
    PAM_DOMAIN_UNKNOWN = 29,
    PAM_APPLE_ACCT_TEMP_LOCK = 1024,
    PAM_APPLE_ACCT_LOCKED = 1025,
    PAM_APPLE_KEK_ERROR = 1026,
    PAM_APPLE_WRONG_CARD = 1027,
    // Linux-PAM only. OpenPAM never returns these; they keep their names for
    // code written against Linux-PAM, with values outside OpenPAM's range.
    PAM_BAD_ITEM = 0x7000,
    PAM_CONV_AGAIN = 0x7001,
    PAM_INCOMPLETE = 0x7002,
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::PamResultCode::*;

    // Values from the macOS SDK's <security/pam_constants.h>.
    #[test]
    fn openpam_result_codes() {
        assert_eq!(PAM_SUCCESS as i32, 0);
        assert_eq!(PAM_SYSTEM_ERR as i32, 4);
        assert_eq!(PAM_PERM_DENIED as i32, 7);
        assert_eq!(PAM_MAXTRIES as i32, 8);
        assert_eq!(PAM_AUTH_ERR as i32, 9);
        assert_eq!(PAM_CRED_INSUFFICIENT as i32, 11);
        assert_eq!(PAM_AUTHINFO_UNAVAIL as i32, 12);
        assert_eq!(PAM_IGNORE as i32, 25);
    }

    #[test]
    fn openpam_flags() {
        assert_eq!(super::PAM_SILENT, 0x8000_0000);
        assert_eq!(super::PAM_ESTABLISH_CRED, 0x1);
    }
}
