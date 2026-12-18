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
        && username.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    valid.then_some(()).ok_or_else(|| {
        "Username must be 3–32 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit."
            .to_string()
    })
}

pub const MAX_BULK_USERS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkEntry {
    pub line: usize,
    pub username: String,
    pub role: Role,
}

/// One user per line: `username` or `username,role` (comma, semicolon, tab or space).
/// Blank lines and lines starting with `#` are ignored. Reports every problem at once.
pub fn parse_bulk(input: &str, default_role: Role) -> Result<Vec<BulkEntry>, Vec<String>> {
    let mut entries: Vec<BulkEntry> = Vec::new();
    let mut errors = Vec::new();
    for (index, raw) in input.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter(|part| !part.is_empty());
        let name = parts.next().expect("a non-empty line has a first part");
        let role_text = parts.next();
        if parts.next().is_some() {
            errors.push(format!(
                "Line {number}: expected `username` or `username,role`."
            ));
            continue;
        }
        let username = normalize_username(name);
        if let Err(message) = validate_username(&username) {
            errors.push(format!("Line {number}: '{name}': {message}"));
            continue;
        }
        let role = match role_text {
            None => default_role,
            Some(text) => match text.to_ascii_lowercase().parse::<Role>() {
                Ok(role) => role,
                Err(_) => {
                    errors.push(format!(
                        "Line {number}: '{text}' is not a role (admin, operator or viewer)."
                    ));
                    continue;
                }
            },
        };
        if let Some(first) = entries.iter().find(|e| e.username == username) {
            errors.push(format!(
                "Line {number}: '{username}' is already listed on line {}.",
                first.line
            ));
            continue;
        }
        entries.push(BulkEntry {
            line: number,
            username,
            role,
        });
    }
    if entries.len() > MAX_BULK_USERS {
        errors.push(format!(
            "At most {MAX_BULK_USERS} users at once; you listed {}.",
            entries.len()
        ));
    }
    if entries.is_empty() && errors.is_empty() {
        errors.push("Enter at least one username.".to_string());
    }
    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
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
            "-dash",
            ".dot",
            "_under",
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

    #[test]
    fn bulk_lines_accept_several_separators_comments_and_default_roles() {
        let input = "# new hires\n\nAlice\nbob,viewer\ncarol;admin\n  dave   operator  \n";
        let entries = parse_bulk(input, Role::Viewer).unwrap();
        let summary: Vec<_> = entries
            .iter()
            .map(|e| (e.line, e.username.as_str(), e.role))
            .collect();
        assert_eq!(
            summary,
            [
                (3, "alice", Role::Viewer),
                (4, "bob", Role::Viewer),
                (5, "carol", Role::Admin),
                (6, "dave", Role::Operator)
            ]
        );
    }

    #[test]
    fn bulk_reports_every_problem_with_its_line_number() {
        let input = "alice\nx\nbob,root\nalice\ncarol,viewer,extra\n-bad";
        let errors = parse_bulk(input, Role::Viewer).unwrap_err();
        assert_eq!(errors.len(), 5, "{errors:?}");
        assert!(errors[0].starts_with("Line 2: 'x'"));
        assert!(errors[1].contains("Line 3") && errors[1].contains("not a role"));
        assert!(errors[2].contains("Line 4") && errors[2].contains("already listed on line 1"));
        assert!(errors[3].contains("Line 5") && errors[3].contains("expected"));
        assert!(errors[4].starts_with("Line 6: '-bad'"));
    }

    #[test]
    fn bulk_rejects_empty_input_and_too_many_users() {
        assert_eq!(
            parse_bulk("", Role::Viewer).unwrap_err(),
            ["Enter at least one username."]
        );
        assert!(parse_bulk("# only a comment\n\n", Role::Viewer).is_err());
        let fifty: String = (0..50).map(|i| format!("user{i:02}\n")).collect();
        assert_eq!(parse_bulk(&fifty, Role::Viewer).unwrap().len(), 50);
        let fifty_one = format!("{fifty}user50\n");
        assert!(parse_bulk(&fifty_one, Role::Viewer).unwrap_err()[0].contains("At most 50"));
    }
}
