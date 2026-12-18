use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Admin, Role::Operator, Role::Viewer];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Viewer => "read-only",
            Self::Operator => "manage peers and who is in which group",
            Self::Admin => "everything, including groups, resources, settings and users",
        }
    }

    pub fn can_operate(self) -> bool {
        self >= Self::Operator
    }

    pub fn is_admin(self) -> bool {
        self == Self::Admin
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "viewer" => Ok(Self::Viewer),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            other => Err(format!("unknown role '{other}'")),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const MIN_PASSWORD_LEN: usize = 12;
const MAX_PASSWORD_LEN: usize = 128;

pub fn normalize_username(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

pub fn validate_username(username: &str) -> Result<(), String> {
    let valid = (3..=32).contains(&username.len())
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    valid.then_some(()).ok_or_else(|| {
        "Username must be 3–32 characters: lowercase letters, digits, '.', '_' or '-'.".to_string()
    })
}

pub fn validate_password(password: &str, username: &str) -> Result<(), String> {
    let length = password.chars().count();
    if length < MIN_PASSWORD_LEN {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_LEN} characters."
        ));
    }
    if length > MAX_PASSWORD_LEN {
        return Err(format!(
            "Password must be at most {MAX_PASSWORD_LEN} characters."
        ));
    }
    if password.eq_ignore_ascii_case(username) {
        return Err("Password must not be the same as the username.".into());
    }
    let first = password.chars().next().expect("length checked above");
    if password.chars().all(|c| c == first) {
        return Err("Password must not be a single repeated character.".into());
    }
    Ok(())
}

const PASSWORD_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn generate_password() -> String {
    let bytes: [u8; 20] = rand::random();
    // 32 symbols, so masking five bits is unbiased.
    let chars: String = bytes
        .iter()
        .map(|b| PASSWORD_ALPHABET[(b & 31) as usize] as char)
        .collect();
    format!(
        "{}-{}-{}-{}",
        &chars[0..5],
        &chars[5..10],
        &chars[10..15],
        &chars[15..20]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_ordered_by_privilege() {
        assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer);
        assert!(
            !Role::Viewer.can_operate()
                && Role::Operator.can_operate()
                && Role::Admin.can_operate()
        );
        assert!(Role::Admin.is_admin() && !Role::Operator.is_admin());
        for role in Role::ALL {
            assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
        }
        assert!("root".parse::<Role>().is_err());
    }

    #[test]
    fn validates_usernames() {
        for ok in ["bob", "alice.smith", "a_b-c", "user123"] {
            assert!(validate_username(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "ab",
            "Alice",
            "has space",
            "x".repeat(33).as_str(),
            "né",
            "a/b",
        ] {
            assert!(validate_username(bad).is_err(), "{bad}");
        }
        assert_eq!(normalize_username("  Alice "), "alice");
    }

    #[test]
    fn validates_passwords() {
        assert!(validate_password("correct horse battery", "bob").is_ok());
        assert!(validate_password("short", "bob").is_err());
        assert!(validate_password("aaaaaaaaaaaaaaaa", "bob").is_err());
        assert!(validate_password("alice.smith.account", "Alice.Smith.Account").is_err());
        assert!(
            validate_password(&"x1".repeat(100), "bob").is_err(),
            "too long"
        );
    }

    #[test]
    fn generated_passwords_are_valid_and_different() {
        let a = generate_password();
        let b = generate_password();
        assert_ne!(a, b);
        assert_eq!(a.len(), 23, "{a}");
        assert!(validate_password(&a, "bob").is_ok());
        assert!(
            a.chars()
                .all(|c| c == '-' || PASSWORD_ALPHABET.contains(&(c as u8)))
        );
    }
}
