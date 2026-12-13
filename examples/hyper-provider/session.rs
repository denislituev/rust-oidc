use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Session {
    id: String,
    user_id: String,
}

pub struct SessionStore {
    sessions: HashMap<String, Session>,
}

impl Session {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }
    pub fn create(&mut self, user_id: &str) -> Session {
        let session = Session {
            id: Uuid::new_v4().to_string(),
            user_id: user_id.to_string(),
        };

        self.sessions.insert(session.id.clone(), session.clone());

        session
    }

    pub fn get(&self, session_id: &str) -> Option<&Session> {
        self.sessions.get(session_id)
    }

    pub fn get_user_id(&self, session_id: &str) -> Option<String> {
        self.sessions
            .get(session_id)
            .map(|session| session.user_id.clone())
    }
}

pub fn parse_session_id(cookie_header: &str) -> Option<String> {
    cookie_header.split(";").map(str::trim).find_map(|cookie| {
        let (name, value) = cookie.split_once("=")?;

        if name == "session_id" && !value.is_empty() {
            Some(value.to_string())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::parse_session_id;

    #[test]
    fn parses_session_id() {
        let cookie = "session_id=abc123";

        assert_eq!(parse_session_id(cookie), Some("abc123".to_string()));
    }

    #[test]
    fn parses_session_id_among_other_cookies() {
        let cookie = "theme=dark; session_id=abc123; language=en";

        assert_eq!(parse_session_id(cookie), Some("abc123".to_string()));
    }

    #[test]
    fn returns_none_when_session_id_is_missing() {
        let cookie = "theme=dark; language=en";

        assert_eq!(parse_session_id(cookie), None);
    }

    #[test]
    fn returns_none_when_session_id_is_empty() {
        let cookie = "session_id=";

        assert_eq!(parse_session_id(cookie), None);
    }
}
