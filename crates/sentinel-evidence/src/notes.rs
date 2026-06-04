use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Analyst notes and bookmarks system — tracks analyst observations,
/// annotations, and bookmarks on events and cases.
pub struct NotesManager {
    notes: HashMap<Uuid, AnalystNote>,
    bookmarks: Vec<Bookmark>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystNote {
    pub note_id: Uuid,
    pub author: String,
    pub content: String,
    pub target_type: NoteTarget,
    pub target_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub tags: Vec<String>,
    pub is_important: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NoteTarget {
    Event,
    Case,
    Alert,
    Evidence,
    Asset,
    Identity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub bookmark_id: Uuid,
    pub analyst: String,
    pub target_type: NoteTarget,
    pub target_id: Uuid,
    pub label: String,
    pub created_at: DateTime<Utc>,
}

impl NotesManager {
    pub fn new() -> Self {
        Self {
            notes: HashMap::new(),
            bookmarks: Vec::new(),
        }
    }

    /// Add a note to an entity
    pub fn add_note(
        &mut self,
        author: &str,
        content: &str,
        target_type: NoteTarget,
        target_id: Uuid,
    ) -> Uuid {
        let note = AnalystNote {
            note_id: Uuid::new_v4(),
            author: author.to_string(),
            content: content.to_string(),
            target_type,
            target_id,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            tags: Vec::new(),
            is_important: false,
        };
        let id = note.note_id;
        self.notes.insert(id, note);
        id
    }

    /// Update a note's content
    pub fn update_note(&mut self, note_id: &Uuid, content: &str) -> bool {
        if let Some(note) = self.notes.get_mut(note_id) {
            note.content = content.to_string();
            note.updated_at = Utc::now();
            true
        } else {
            false
        }
    }

    /// Get notes for a specific entity
    pub fn notes_for(&self, target_type: &NoteTarget, target_id: &Uuid) -> Vec<&AnalystNote> {
        self.notes
            .values()
            .filter(|n| n.target_type == *target_type && n.target_id == *target_id)
            .collect()
    }

    /// Add a bookmark
    pub fn add_bookmark(
        &mut self,
        analyst: &str,
        target_type: NoteTarget,
        target_id: Uuid,
        label: &str,
    ) -> Uuid {
        let bookmark = Bookmark {
            bookmark_id: Uuid::new_v4(),
            analyst: analyst.to_string(),
            target_type,
            target_id,
            label: label.to_string(),
            created_at: Utc::now(),
        };
        let id = bookmark.bookmark_id;
        self.bookmarks.push(bookmark);
        id
    }

    /// Get all bookmarks
    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.bookmarks
    }

    /// Search notes by content substring
    pub fn search(&self, query: &str) -> Vec<&AnalystNote> {
        let query_lower = query.to_lowercase();
        self.notes
            .values()
            .filter(|n| n.content.to_lowercase().contains(&query_lower))
            .collect()
    }

    pub fn note_count(&self) -> usize {
        self.notes.len()
    }
}

impl Default for NotesManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_notes_workflow() {
        let mut manager = NotesManager::new();
        let event_id = Uuid::new_v4();

        let note_id = manager.add_note(
            "analyst1",
            "This process ancestry looks suspicious",
            NoteTarget::Event,
            event_id,
        );

        let notes = manager.notes_for(&NoteTarget::Event, &event_id);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].content.contains("suspicious"));

        manager.update_note(&note_id, "Confirmed: malicious activity");
        let notes = manager.notes_for(&NoteTarget::Event, &event_id);
        assert!(notes[0].content.contains("malicious"));
    }

    #[test]
    fn test_bookmarks() {
        let mut manager = NotesManager::new();
        manager.add_bookmark("analyst1", NoteTarget::Alert, Uuid::new_v4(), "Critical alert");
        assert_eq!(manager.bookmarks().len(), 1);
    }
}
