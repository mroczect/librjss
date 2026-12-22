use crate::handler::config::ClientConfig;
use crate::handler::error::JssError;
use reqwest::Url;

pub(crate) fn build_join_url(config: &ClientConfig, path: &str) -> Result<Url, JssError> {
    let suffix_start = path
        .char_indices()
        .find(|(_, ch)| matches!(ch, '?' | '#'))
        .map(|(index, _)| index)
        .unwrap_or(path.len());

    let (raw_path, suffix) = path.split_at(suffix_start);

    let mut decoded_path = raw_path.to_owned();
    let mut fully_decoded = false;

    for _ in 0..=8 {
        let next = urlencoding::decode(&decoded_path)
            .map_err(|_| JssError::Validation("Invalid URL path encoding".into()))?
            .into_owned();
        if next == decoded_path {
            fully_decoded = true;
            break;
        }
        decoded_path = next;
    }

    if !fully_decoded {
        return Err(JssError::Validation("Excessively encoded URL path".into()));
    }

    if decoded_path.contains("://")
        || decoded_path.contains('\\')
        || decoded_path.contains('?')
        || decoded_path.contains('#')
    {
        return Err(JssError::Validation("Invalid URL path".into()));
    }

    if decoded_path
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(JssError::Validation("Path traversal not allowed".into()));
    }

    let normalized = format!("{decoded_path}{suffix}");
    let joined = config
        .base_url
        .join(&normalized)
        .map_err(|e| JssError::Parse(format!("URL join error: {e}")))?;
    config.validate_joined_url(&joined)?;
    Ok(joined)
}
