//! Windows Task Scheduler forensics.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledTaskInfo {
    pub name: String,
    pub path: String,
    pub enabled: bool,
    pub action_type: TaskActionType,
    pub command: String,
    pub arguments: Option<String>,
    pub trigger_type: String,
    pub run_as_user: Option<String>,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskActionType { Execute, ComHandler, SendEmail, ShowMessage }

pub fn is_suspicious_task(task: &ScheduledTaskInfo) -> (bool, Option<String>) {
    let cmd_lower = task.command.to_lowercase();
    let suspicious_cmds = ["powershell", "cmd.exe", "wscript", "cscript", "mshta", "certutil", "bitsadmin"];
    for s in &suspicious_cmds {
        if cmd_lower.contains(s) {
            if let Some(ref args) = task.arguments {
                if args.contains("http") || args.contains("-enc") || args.contains("base64") {
                    return (true, Some(format!("Scheduled task runs suspicious command: {} {}", task.command, args)));
                }
            }
        }
    }
    if task.hidden {
        return (true, Some("Hidden scheduled task".to_string()));
    }
    (false, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_task() {
        let task = ScheduledTaskInfo {
            name: "EvilTask".to_string(), path: "\\".to_string(), enabled: true,
            action_type: TaskActionType::Execute, command: "powershell.exe".to_string(),
            arguments: Some("-enc SGVsbG8=".to_string()),
            trigger_type: "TimeTrigger".to_string(), run_as_user: Some("SYSTEM".to_string()),
            hidden: false,
        };
        let (sus, reason) = is_suspicious_task(&task);
        assert!(sus);
        assert!(reason.is_some());
    }
}
