use crate::api::Permission;

/// Validate that a plugin's requested permissions are within allowed bounds
pub fn validate_permissions(requested: &[Permission], allowed: &[Permission]) -> Vec<Permission> {
    requested
        .iter()
        .filter(|req| {
            allowed
                .iter()
                .any(|allowed| std::mem::discriminant(*req) == std::mem::discriminant(allowed))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_permission_validation() {
        let requested = vec![Permission::ReadEvents, Permission::NetworkLocal];
        let allowed = vec![Permission::ReadEvents, Permission::ReadGraph];

        let granted = validate_permissions(&requested, &allowed);
        assert_eq!(granted.len(), 1);
    }
}
