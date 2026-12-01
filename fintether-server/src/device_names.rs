use std::collections::HashSet;

use fintether_protocol::device_name::validate_display_name;

use crate::traits::DeviceSummary;

const DISPLAY_NAME_MAX_LEN: usize = 64;

/// Default enroll label from the OS hostname, capped for `validate_display_name`.
fn truncate_display_name_candidate(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return "device".into();
    }
    if s.len() <= DISPLAY_NAME_MAX_LEN {
        return s.to_string();
    }
    s.chars().take(DISPLAY_NAME_MAX_LEN).collect()
}

pub fn default_hostname() -> String {
    truncate_display_name_candidate(
        &hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "device".into()),
    )
}

fn taken_lower(taken: &HashSet<String>) -> HashSet<String> {
    taken.iter().map(|s| s.to_ascii_lowercase()).collect()
}

pub fn enroll_display_name(
    requested: Option<String>,
    taken: &HashSet<String>,
) -> anyhow::Result<String> {
    let raw = requested.unwrap_or_else(default_hostname);
    let validated = validate_display_name(&raw)?;
    Ok(uniquify_display_name_ci(&validated, &taken_lower(taken)))
}

fn uniquify_display_name_ci(base: &str, taken_lower: &HashSet<String>) -> String {
    let base_l = base.to_ascii_lowercase();
    if !taken_lower.contains(&base_l) {
        return base.to_string();
    }
    for n in 2..=9999 {
        let candidate = if base.len() + 1 + n.to_string().len() <= 64 {
            format!("{base}-{n}")
        } else {
            let trim = 64usize.saturating_sub(1 + n.to_string().len());
            format!("{}-{n}", &base[..trim])
        };
        if !taken_lower.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
    format!("{base}-{}", ulid::Ulid::new())
}

pub fn resolve_device_ref(devices: &[DeviceSummary], ref_str: &str) -> anyhow::Result<String> {
    if let Some(d) = devices
        .iter()
        .find(|d| d.device_id == ref_str && !d.revoked)
    {
        return Ok(d.device_id.clone());
    }
    let matches: Vec<_> = devices
        .iter()
        .filter(|d| !d.revoked && d.display_name.eq_ignore_ascii_case(ref_str))
        .collect();
    match matches.len() {
        0 => anyhow::bail!("unknown device: no device_id or display_name matching {ref_str:?}"),
        1 => Ok(matches[0].device_id.clone()),
        _ => anyhow::bail!("ambiguous device display_name {ref_str:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_hostnames_fit_display_name_limit() {
        let long = "a".repeat(100);
        let trimmed = truncate_display_name_candidate(&long);
        assert_eq!(trimmed.len(), DISPLAY_NAME_MAX_LEN);
        assert!(validate_display_name(&trimmed).is_ok());
    }
}
