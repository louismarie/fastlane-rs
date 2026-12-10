//! Pure-Rust Apple StoreKit 2 `.storekit` JSON configuration auditor (`validate-storekit`).
//!
//! Validates Xcode StoreKit Configuration files (`.storekit` v1/v2/v3/v4):
//! - Global unique `productID` (and `internalID`) enforcement across `products` & `subscriptionGroups`
//! - Subscription group integrity (`id`, `name`, matching `subscriptionGroupID`, `groupNumber >= 1`,
//!   valid `recurringSubscriptionPeriod` `P1W`/`P1M`/`P2M`/`P3M`/`P6M`/`P1Y`, valid product `type`)
//! - Non-overlapping introductory / promotional / win-back / offer-code date windows, valid ISO 8601
//!   start/end dates, unique `offerID` per subscription, and `paymentMode` price consistency
//! - Currency & price consistency across all products and subscriptions (no mixed currencies,
//!   non-negative decimal prices, offer price <= base subscription price)
//! - Required localization completeness (non-empty `displayName` & `description`, valid locale tag,
//!   no duplicate locales, coverage of `--required-locales` & configured `settings._locale`)

use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Official App Store Connect auto-renewable recurring subscription periods (ISO 8601).
pub const VALID_RECURRING_PERIODS: &[&str] = &["P1W", "P1M", "P2M", "P3M", "P6M", "P1Y"];

/// Official App Store Connect offer periods (ISO 8601).
pub const VALID_OFFER_PERIODS: &[&str] = &[
    "P1D", "P3D", "P1W", "P2W", "P1M", "P2M", "P3M", "P6M", "P1Y",
];

/// Valid StoreKit non-subscription product types.
pub const VALID_PRODUCT_TYPES: &[&str] =
    &["Consumable", "NonConsumable", "NonRenewingSubscription"];

/// Valid StoreKit offer payment modes.
pub const VALID_OFFER_PAYMENT_MODES: &[&str] = &["free", "payAsYouGo", "payUpFront", "none"];

/// Severity of a `.storekit` audit diagnostic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum StoreKitSeverity {
    Error,
    Warning,
}

/// Individual audit diagnostic for a `.storekit` configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreKitIssue {
    pub severity: StoreKitSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub message: String,
}

/// Validation policy options for `.storekit` auditing.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreKitValidationOptions {
    /// Locales that MUST be present on every product and subscription (e.g. `["en_US", "fr_FR"]`).
    #[serde(default)]
    pub required_locales: Vec<String>,
    /// Optional expected currency code/symbol (e.g. `"USD"`, `"EUR"`, `"$"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_currency: Option<String>,
}

/// Parsed decimal price representation (`minor_units` = price * 10_000 for exact integer comparison).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedStoreKitPrice {
    pub raw: String,
    pub scaled_units: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// Summary of an audited `.storekit` configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreKitAuditReport {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storefront: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_locale: Option<String>,
    pub product_count: usize,
    pub subscription_group_count: usize,
    pub subscription_count: usize,
    pub offer_count: usize,
    pub product_ids: Vec<String>,
    pub locales: Vec<String>,
    pub detected_currencies: Vec<String>,
    pub errors: Vec<StoreKitIssue>,
    pub warnings: Vec<StoreKitIssue>,
}

#[derive(Debug, Clone)]
struct OfferWindow {
    label: String,
    start_secs: i64,
    end_secs: i64,
}

/// Parse a StoreKit `displayPrice` string (e.g. `"9.99"`, `"$9.99"`, `"€4.99"`, `"9.99 USD"`, `"0"`).
/// Returns scaled integer units (× 10,000) and optional normalized currency code (`USD`, `EUR`, `GBP`, `JPY`, etc.).
pub fn parse_storekit_price(raw: &str) -> Option<ParsedStoreKitPrice> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut currency: Option<String> = None;
    let mut rest = trimmed;

    // Leading currency symbol or 3-letter ISO code
    if let Some(after) = rest.strip_prefix('$') {
        currency = Some("USD".to_string());
        rest = after.trim();
    } else if let Some(after) = rest.strip_prefix('€') {
        currency = Some("EUR".to_string());
        rest = after.trim();
    } else if let Some(after) = rest.strip_prefix('£') {
        currency = Some("GBP".to_string());
        rest = after.trim();
    } else if let Some(after) = rest.strip_prefix('¥') {
        currency = Some("JPY".to_string());
        rest = after.trim();
    } else if rest.len() > 3 {
        let head = rest.get(0..3)?;
        let sep = rest.as_bytes().get(3).copied();
        if head.chars().all(|c| c.is_ascii_uppercase()) && sep == Some(b' ') {
            currency = Some(head.to_string());
            rest = rest.get(4..)?.trim();
        }
    }

    // Trailing currency symbol or 3-letter ISO code
    if let Some(before) = rest.strip_suffix('€') {
        if currency.is_some() {
            return None;
        }
        currency = Some("EUR".to_string());
        rest = before.trim();
    } else if let Some(before) = rest.strip_suffix('$') {
        if currency.is_some() {
            return None;
        }
        currency = Some("USD".to_string());
        rest = before.trim();
    } else if let Some(before) = rest.strip_suffix('£') {
        if currency.is_some() {
            return None;
        }
        currency = Some("GBP".to_string());
        rest = before.trim();
    } else if let Some(before) = rest.strip_suffix('¥') {
        if currency.is_some() {
            return None;
        }
        currency = Some("JPY".to_string());
        rest = before.trim();
    } else if let Some((num_part, code_part)) = rest.rsplit_once(' ') {
        let code = code_part.trim();
        if code.len() == 3 && code.chars().all(|c| c.is_ascii_uppercase()) {
            if currency.is_some() {
                return None;
            }
            currency = Some(code.to_string());
            rest = num_part.trim();
        }
    }

    if rest.is_empty() || rest.starts_with('-') || rest.starts_with('+') {
        return None;
    }

    // Parse exact decimal up to 4 fractional digits (no float rounding drift)
    let (whole_str, frac_str) = match rest.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') || f.is_empty() || f.len() > 4 {
                return None;
            }
            (w, f)
        }
        None => (rest, ""),
    };

    if whole_str.is_empty() || !whole_str.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !frac_str.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    let whole = whole_str.parse::<i64>().ok()?;
    let mut frac_scaled = 0i64;
    let mut mult = 1000i64;
    for ch in frac_str.chars() {
        let digit = (ch as u8).checked_sub(b'0')? as i64;
        frac_scaled = frac_scaled.checked_add(digit.checked_mul(mult)?)?;
        mult /= 10;
    }
    let scaled_units = whole.checked_mul(10_000)?.checked_add(frac_scaled)?;

    Some(ParsedStoreKitPrice {
        raw: raw.to_string(),
        scaled_units,
        currency,
    })
}

/// Parse an ISO-8601 date or UTC timestamp (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
pub fn parse_iso8601_timestamp(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (date_part, time_part) = match s.split_once('T').or_else(|| s.split_once(' ')) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };

    let d_parts: Vec<&str> = date_part.split('-').collect();
    if d_parts.len() != 3 {
        return None;
    }
    let year: i64 = d_parts.first()?.parse().ok()?;
    let month: u32 = d_parts.get(1)?.parse().ok()?;
    let day: u32 = d_parts.get(2)?.parse().ok()?;
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }

    let (hour, min, sec) = if let Some(tp) = time_part {
        let clean = tp
            .strip_suffix('Z')
            .or_else(|| tp.strip_suffix('z'))
            .unwrap_or(tp);
        // Reject unsupported timezone offsets that contain malformed chars, allow plain HH:MM:SS
        let main_time = clean.split('.').next().unwrap_or(clean);
        let t_parts: Vec<&str> = main_time.split(':').collect();
        if t_parts.len() != 3 {
            return None;
        }
        let h: i64 = t_parts.first()?.parse().ok()?;
        let m: i64 = t_parts.get(1)?.parse().ok()?;
        let sc: i64 = t_parts.get(2)?.parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=59).contains(&sc) {
            return None;
        }
        (h, m, sc)
    } else {
        (0, 0, 0)
    };

    let days = days_from_civil(year, month as i64, day as i64);
    days.checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Check if a StoreKit `productID` has valid App Store characters (`[A-Za-z0-9._-]`, non-empty).
pub fn is_valid_storekit_product_id(id: &str) -> bool {
    let t = id.trim();
    !t.is_empty()
        && t.len() <= 100
        && !t.starts_with('.')
        && !t.ends_with('.')
        && !t.contains("..")
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Check if a StoreKit locale tag looks valid (e.g. `en_US`, `fr_FR`, `ja`, `zh_Hans`, `en-GB`).
pub fn is_valid_storekit_locale(locale: &str) -> bool {
    let t = locale.trim();
    if t.len() < 2 || t.len() > 20 {
        return false;
    }
    let parts: Vec<&str> = t.split(['_', '-']).collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    let Some(lang) = parts.first() else {
        return false;
    };
    if !(2..=3).contains(&lang.len()) || !lang.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    for extra in parts.iter().skip(1) {
        if extra.is_empty() || !extra.chars().all(|c| c.is_ascii_alphanumeric()) {
            return false;
        }
    }
    true
}

/// Normalize a StoreKit currency identifier (symbol or ISO code) to a canonical uppercase code.
fn normalize_currency_hint(raw: &str) -> String {
    match raw.trim() {
        "$" => "USD".to_string(),
        "€" => "EUR".to_string(),
        "£" => "GBP".to_string(),
        "¥" => "JPY".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

/// Expected primary currency for common Apple App Store storefront codes.
fn storefront_expected_currency(storefront: &str) -> Option<&'static str> {
    match storefront.trim().to_ascii_uppercase().as_str() {
        "USA" => Some("USD"),
        "FRA" | "DEU" | "ESP" | "ITA" | "NLD" | "BEL" | "AUT" | "IRL" | "PRT" => Some("EUR"),
        "GBR" => Some("GBP"),
        "JPN" => Some("JPY"),
        "CAN" => Some("CAD"),
        "AUS" => Some("AUD"),
        "CHE" => Some("CHF"),
        _ => None,
    }
}

/// Audit a `.storekit` file on disk.
pub fn validate_storekit_file(
    path: &Path,
    opts: &StoreKitValidationOptions,
) -> Result<StoreKitAuditReport, FastlaneError> {
    let raw = fs::read_to_string(path)?;
    validate_storekit_str(&raw, opts)
}

/// Audit an Apple StoreKit 2 `.storekit` JSON configuration string.
pub fn validate_storekit_str(
    json_str: &str,
    opts: &StoreKitValidationOptions,
) -> Result<StoreKitAuditReport, FastlaneError> {
    let root: JsonValue =
        serde_json::from_str(json_str).map_err(|e| FastlaneError::StoreKitError {
            message: format!("invalid .storekit JSON: {e}"),
        })?;
    let obj = root
        .as_object()
        .ok_or_else(|| FastlaneError::StoreKitError {
            message: ".storekit root must be a JSON object".to_string(),
        })?;

    let mut errors: Vec<StoreKitIssue> = Vec::new();
    let mut warnings: Vec<StoreKitIssue> = Vec::new();

    let identifier = json_str_field(obj, "identifier");
    let version = obj
        .get("version")
        .and_then(|v| v.as_object())
        .and_then(|vo| {
            let maj = vo.get("major").and_then(JsonValue::as_u64)?;
            let min = vo.get("minor").and_then(JsonValue::as_u64).unwrap_or(0);
            Some(format!("{maj}.{min}"))
        });

    let settings = obj.get("settings").and_then(JsonValue::as_object);
    let storefront = settings.and_then(|s| json_str_field(s, "_storefront"));
    let default_locale = settings.and_then(|s| json_str_field(s, "_locale"));

    // Determine effective required locales (CLI/options + settings._locale if present)
    let mut effective_required_locales: BTreeSet<String> = opts
        .required_locales
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(ref dl) = default_locale {
        effective_required_locales.insert(dl.clone());
    }

    let mut seen_product_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_internal_ids: BTreeSet<String> = BTreeSet::new();
    let mut all_locales: BTreeSet<String> = BTreeSet::new();
    let mut detected_currencies: BTreeSet<String> = BTreeSet::new();
    let mut currency_sources: Vec<(String, String)> = Vec::new();

    let mut product_count = 0usize;
    let mut subscription_group_count = 0usize;
    let mut subscription_count = 0usize;
    let mut offer_count = 0usize;

    // 1. Validate non-auto-renewable `products`
    if let Some(products_val) = obj.get("products") {
        let Some(products_arr) = products_val.as_array() else {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_invalid_products_field".to_string(),
                product_id: None,
                group_id: None,
                message: "`products` field must be a JSON array".to_string(),
            });
            return Ok(build_report(
                identifier,
                version,
                storefront,
                default_locale,
                0,
                0,
                0,
                0,
                seen_product_ids,
                all_locales,
                detected_currencies,
                errors,
                warnings,
            ));
        };

        for (idx, p_val) in products_arr.iter().enumerate() {
            let Some(p_obj) = p_val.as_object() else {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_invalid_product_entry".to_string(),
                    product_id: None,
                    group_id: None,
                    message: format!("products[{idx}] must be a JSON object"),
                });
                continue;
            };
            product_count += 1;
            let pid = json_str_field(p_obj, "productID");
            let pid_label = pid.clone().unwrap_or_else(|| format!("products[{idx}]"));

            // Unique productID
            match &pid {
                None => {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_missing_product_id".to_string(),
                        product_id: None,
                        group_id: None,
                        message: format!("products[{idx}] is missing productID"),
                    });
                }
                Some(id) => {
                    if !is_valid_storekit_product_id(id) {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_invalid_product_id".to_string(),
                            product_id: Some(id.clone()),
                            group_id: None,
                            message: format!("productID '{id}' contains invalid characters"),
                        });
                    } else if !seen_product_ids.insert(id.clone()) {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_duplicate_product_id".to_string(),
                            product_id: Some(id.clone()),
                            group_id: None,
                            message: format!(
                                "duplicate productID '{id}' in .storekit configuration"
                            ),
                        });
                    }
                }
            }

            if let Some(iid) = json_str_field(p_obj, "internalID") {
                if !seen_internal_ids.insert(iid.clone()) {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_duplicate_internal_id".to_string(),
                        product_id: pid.clone(),
                        group_id: None,
                        message: format!("duplicate internalID '{iid}' on product '{pid_label}'"),
                    });
                }
            }

            // Product type
            match json_str_field(p_obj, "type") {
                Some(ref t) if VALID_PRODUCT_TYPES.contains(&t.as_str()) => {}
                Some(other) => {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_invalid_product_type".to_string(),
                        product_id: pid.clone(),
                        group_id: None,
                        message: format!(
                            "product '{pid_label}' has invalid type '{other}' (expected one of {})",
                            VALID_PRODUCT_TYPES.join(", ")
                        ),
                    });
                }
                None => {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_missing_product_type".to_string(),
                        product_id: pid.clone(),
                        group_id: None,
                        message: format!("product '{pid_label}' is missing required `type`"),
                    });
                }
            }

            // Price & currency
            if let Some(parsed_price) = validate_item_price(p_obj, &pid_label, None, &mut errors) {
                if let Some(cur) = parsed_price.currency {
                    detected_currencies.insert(cur.clone());
                    currency_sources.push((pid_label.clone(), cur));
                }
            }

            // Localizations
            validate_localizations(
                p_obj.get("localizations"),
                &pid_label,
                pid.as_deref(),
                None,
                &effective_required_locales,
                &mut all_locales,
                &mut errors,
            );
        }
    }

    // 2. Validate `subscriptionGroups`
    let mut seen_group_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(groups_val) = obj.get("subscriptionGroups") {
        let Some(groups_arr) = groups_val.as_array() else {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_invalid_subscription_groups_field".to_string(),
                product_id: None,
                group_id: None,
                message: "`subscriptionGroups` field must be a JSON array".to_string(),
            });
            return Ok(build_report(
                identifier,
                version,
                storefront,
                default_locale,
                product_count,
                subscription_group_count,
                subscription_count,
                offer_count,
                seen_product_ids,
                all_locales,
                detected_currencies,
                errors,
                warnings,
            ));
        };

        for (g_idx, g_val) in groups_arr.iter().enumerate() {
            let Some(g_obj) = g_val.as_object() else {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_invalid_group_entry".to_string(),
                    product_id: None,
                    group_id: None,
                    message: format!("subscriptionGroups[{g_idx}] must be a JSON object"),
                });
                continue;
            };
            subscription_group_count += 1;

            let gid = json_str_field(g_obj, "id");
            let gid_label = gid
                .clone()
                .unwrap_or_else(|| format!("subscriptionGroups[{g_idx}]"));

            match &gid {
                None => {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_missing_group_id".to_string(),
                        product_id: None,
                        group_id: None,
                        message: format!("subscriptionGroups[{g_idx}] is missing `id`"),
                    });
                }
                Some(id) => {
                    if !seen_group_ids.insert(id.clone()) {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_duplicate_group_id".to_string(),
                            product_id: None,
                            group_id: Some(id.clone()),
                            message: format!("duplicate subscription group id '{id}'"),
                        });
                    }
                }
            }

            if json_str_field(g_obj, "name").is_none() {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_missing_group_name".to_string(),
                    product_id: None,
                    group_id: gid.clone(),
                    message: format!("subscription group '{gid_label}' is missing `name`"),
                });
            }

            // Validate group localizations if provided
            if let Some(loc_val) = g_obj.get("localizations") {
                if let Some(arr) = loc_val.as_array() {
                    if !arr.is_empty() {
                        validate_localizations(
                            Some(loc_val),
                            &format!("group:{gid_label}"),
                            None,
                            gid.as_deref(),
                            &BTreeSet::new(),
                            &mut all_locales,
                            &mut errors,
                        );
                    }
                }
            }

            let subs_arr = g_obj
                .get("subscriptions")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();

            if subs_arr.is_empty() {
                warnings.push(StoreKitIssue {
                    severity: StoreKitSeverity::Warning,
                    code: "storekit_empty_subscription_group".to_string(),
                    product_id: None,
                    group_id: gid.clone(),
                    message: format!("subscription group '{gid_label}' contains no subscriptions"),
                });
            }

            for (s_idx, s_val) in subs_arr.iter().enumerate() {
                let Some(s_obj) = s_val.as_object() else {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_invalid_subscription_entry".to_string(),
                        product_id: None,
                        group_id: gid.clone(),
                        message: format!(
                            "subscriptionGroups[{g_idx}].subscriptions[{s_idx}] must be a JSON object"
                        ),
                    });
                    continue;
                };
                subscription_count += 1;

                let pid = json_str_field(s_obj, "productID");
                let pid_label = pid
                    .clone()
                    .unwrap_or_else(|| format!("{gid_label}.subscriptions[{s_idx}]"));

                // Unique productID across products + subscriptions
                match &pid {
                    None => {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_missing_product_id".to_string(),
                            product_id: None,
                            group_id: gid.clone(),
                            message: format!(
                                "subscription in group '{gid_label}' is missing productID"
                            ),
                        });
                    }
                    Some(id) => {
                        if !is_valid_storekit_product_id(id) {
                            errors.push(StoreKitIssue {
                                severity: StoreKitSeverity::Error,
                                code: "storekit_invalid_product_id".to_string(),
                                product_id: Some(id.clone()),
                                group_id: gid.clone(),
                                message: format!(
                                    "subscription productID '{id}' contains invalid characters"
                                ),
                            });
                        } else if !seen_product_ids.insert(id.clone()) {
                            errors.push(StoreKitIssue {
                                severity: StoreKitSeverity::Error,
                                code: "storekit_duplicate_product_id".to_string(),
                                product_id: Some(id.clone()),
                                group_id: gid.clone(),
                                message: format!(
                                    "duplicate productID '{id}' across products/subscriptions"
                                ),
                            });
                        }
                    }
                }

                if let Some(iid) = json_str_field(s_obj, "internalID") {
                    if !seen_internal_ids.insert(iid.clone()) {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_duplicate_internal_id".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "duplicate internalID '{iid}' on subscription '{pid_label}'"
                            ),
                        });
                    }
                }

                // subscriptionGroupID integrity
                if let (Some(ref expected_gid), Some(ref declared_gid)) =
                    (&gid, &json_str_field(s_obj, "subscriptionGroupID"))
                {
                    if expected_gid != declared_gid {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_sub_group_id_mismatch".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "subscription '{pid_label}' declares subscriptionGroupID '{declared_gid}' but belongs to group '{expected_gid}'"
                            ),
                        });
                    }
                }

                // Type must be RecurringSubscription if present
                if let Some(ref sub_type) = json_str_field(s_obj, "type") {
                    if sub_type != "RecurringSubscription" {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_invalid_subscription_type".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "subscription '{pid_label}' has invalid type '{sub_type}' (expected 'RecurringSubscription')"
                            ),
                        });
                    }
                }

                // groupNumber >= 1
                if let Some(gn) = s_obj.get("groupNumber").and_then(JsonValue::as_i64) {
                    if gn < 1 {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_invalid_group_number".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "subscription '{pid_label}' has invalid groupNumber {gn} (must be >= 1)"
                            ),
                        });
                    }
                }

                // recurringSubscriptionPeriod
                match json_str_field(s_obj, "recurringSubscriptionPeriod") {
                    Some(ref p) if VALID_RECURRING_PERIODS.contains(&p.as_str()) => {}
                    Some(other) => {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_invalid_subscription_period".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "subscription '{pid_label}' has invalid recurringSubscriptionPeriod '{other}' (expected one of {})",
                                VALID_RECURRING_PERIODS.join(", ")
                            ),
                        });
                    }
                    None => {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_missing_subscription_period".to_string(),
                            product_id: pid.clone(),
                            group_id: gid.clone(),
                            message: format!(
                                "subscription '{pid_label}' is missing recurringSubscriptionPeriod"
                            ),
                        });
                    }
                }

                // Base price & currency
                let base_price =
                    validate_item_price(s_obj, &pid_label, gid.as_deref(), &mut errors);
                if let Some(ref bp) = base_price {
                    if let Some(ref cur) = bp.currency {
                        detected_currencies.insert(cur.clone());
                        currency_sources.push((pid_label.clone(), cur.clone()));
                    }
                }

                // Localizations
                validate_localizations(
                    s_obj.get("localizations"),
                    &pid_label,
                    pid.as_deref(),
                    gid.as_deref(),
                    &effective_required_locales,
                    &mut all_locales,
                    &mut errors,
                );

                // Offers & non-overlapping offer windows
                offer_count += validate_subscription_offers(
                    s_obj,
                    &pid_label,
                    pid.as_deref(),
                    gid.as_deref(),
                    base_price.as_ref(),
                    &mut detected_currencies,
                    &mut currency_sources,
                    &mut errors,
                );
            }
        }
    }

    // 3. Ensure at least one product or subscription exists
    if product_count == 0 && subscription_count == 0 {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_empty_configuration".to_string(),
            product_id: None,
            group_id: None,
            message: ".storekit configuration defines neither products nor subscriptions"
                .to_string(),
        });
    }

    // 4. Currency consistency checks
    if detected_currencies.len() > 1 {
        let cur_list: Vec<String> = detected_currencies.iter().cloned().collect();
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_currency_inconsistency".to_string(),
            product_id: None,
            group_id: None,
            message: format!(
                "inconsistent currencies detected across .storekit items: {} ({})",
                cur_list.join(", "),
                currency_sources
                    .iter()
                    .take(4)
                    .map(|(id, c)| format!("{id}={c}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }

    if let Some(ref exp_cur_raw) = opts.expected_currency {
        let exp_cur = normalize_currency_hint(exp_cur_raw);
        for cur in &detected_currencies {
            if cur != &exp_cur {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_currency_mismatch".to_string(),
                    product_id: None,
                    group_id: None,
                    message: format!(
                        "detected currency '{cur}' does not match expected currency '{exp_cur}'"
                    ),
                });
            }
        }
    } else if let Some(ref sf) = storefront {
        if let Some(sf_cur) = storefront_expected_currency(sf) {
            for cur in &detected_currencies {
                if cur != sf_cur {
                    warnings.push(StoreKitIssue {
                        severity: StoreKitSeverity::Warning,
                        code: "storekit_storefront_currency_mismatch".to_string(),
                        product_id: None,
                        group_id: None,
                        message: format!(
                            "detected currency '{cur}' does not match storefront '{sf}' default currency '{sf_cur}'"
                        ),
                    });
                }
            }
        }
    }

    Ok(build_report(
        identifier,
        version,
        storefront,
        default_locale,
        product_count,
        subscription_group_count,
        subscription_count,
        offer_count,
        seen_product_ids,
        all_locales,
        detected_currencies,
        errors,
        warnings,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    identifier: Option<String>,
    version: Option<String>,
    storefront: Option<String>,
    default_locale: Option<String>,
    product_count: usize,
    subscription_group_count: usize,
    subscription_count: usize,
    offer_count: usize,
    product_ids: BTreeSet<String>,
    locales: BTreeSet<String>,
    detected_currencies: BTreeSet<String>,
    errors: Vec<StoreKitIssue>,
    warnings: Vec<StoreKitIssue>,
) -> StoreKitAuditReport {
    StoreKitAuditReport {
        valid: errors.is_empty(),
        identifier,
        version,
        storefront,
        default_locale,
        product_count,
        subscription_group_count,
        subscription_count,
        offer_count,
        product_ids: product_ids.into_iter().collect(),
        locales: locales.into_iter().collect(),
        detected_currencies: detected_currencies.into_iter().collect(),
        errors,
        warnings,
    }
}

fn json_str_field(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn validate_item_price(
    obj: &serde_json::Map<String, JsonValue>,
    pid_label: &str,
    group_id: Option<&str>,
    errors: &mut Vec<StoreKitIssue>,
) -> Option<ParsedStoreKitPrice> {
    let Some(raw_price) = json_str_field(obj, "displayPrice") else {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_missing_price".to_string(),
            product_id: Some(pid_label.to_string()),
            group_id: group_id.map(String::from),
            message: format!("item '{pid_label}' is missing displayPrice"),
        });
        return None;
    };
    let Some(parsed) = parse_storekit_price(&raw_price) else {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_invalid_price".to_string(),
            product_id: Some(pid_label.to_string()),
            group_id: group_id.map(String::from),
            message: format!("item '{pid_label}' has invalid displayPrice '{raw_price}'"),
        });
        return None;
    };
    if parsed.scaled_units <= 0 {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_zero_base_price".to_string(),
            product_id: Some(pid_label.to_string()),
            group_id: group_id.map(String::from),
            message: format!(
                "item '{pid_label}' base displayPrice '{raw_price}' must be greater than zero"
            ),
        });
    }
    Some(parsed)
}

fn validate_localizations(
    loc_val: Option<&JsonValue>,
    label: &str,
    product_id: Option<&str>,
    group_id: Option<&str>,
    required_locales: &BTreeSet<String>,
    all_locales: &mut BTreeSet<String>,
    errors: &mut Vec<StoreKitIssue>,
) {
    let Some(arr) = loc_val.and_then(JsonValue::as_array) else {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_missing_localizations".to_string(),
            product_id: product_id.map(String::from),
            group_id: group_id.map(String::from),
            message: format!("'{label}' is missing localizations array"),
        });
        return;
    };

    if arr.is_empty() {
        errors.push(StoreKitIssue {
            severity: StoreKitSeverity::Error,
            code: "storekit_missing_localizations".to_string(),
            product_id: product_id.map(String::from),
            group_id: group_id.map(String::from),
            message: format!("'{label}' must declare at least one localization"),
        });
        return;
    }

    let mut present_locales: BTreeSet<String> = BTreeSet::new();
    for (idx, entry) in arr.iter().enumerate() {
        let Some(e_obj) = entry.as_object() else {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_invalid_localization".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!("'{label}' localizations[{idx}] must be a JSON object"),
            });
            continue;
        };
        let Some(locale) = json_str_field(e_obj, "locale") else {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_missing_locale_tag".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!("'{label}' localizations[{idx}] is missing `locale`"),
            });
            continue;
        };
        if !is_valid_storekit_locale(&locale) {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_invalid_locale_tag".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!("'{label}' has invalid locale identifier '{locale}'"),
            });
        }
        if !present_locales.insert(locale.clone()) {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_duplicate_locale".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!("'{label}' declares duplicate localization for '{locale}'"),
            });
        }
        all_locales.insert(locale.clone());

        if json_str_field(e_obj, "displayName").is_none() {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_empty_localization_field".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!(
                    "'{label}' localization '{locale}' has empty or missing displayName"
                ),
            });
        }
        if product_id.is_some() && json_str_field(e_obj, "description").is_none() {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_empty_localization_field".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!(
                    "'{label}' localization '{locale}' has empty or missing description"
                ),
            });
        }
    }

    for req in required_locales {
        if !present_locales.contains(req) {
            errors.push(StoreKitIssue {
                severity: StoreKitSeverity::Error,
                code: "storekit_missing_required_locale".to_string(),
                product_id: product_id.map(String::from),
                group_id: group_id.map(String::from),
                message: format!("'{label}' is missing required localization '{req}'"),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_subscription_offers(
    sub_obj: &serde_json::Map<String, JsonValue>,
    pid_label: &str,
    product_id: Option<&str>,
    group_id: Option<&str>,
    base_price: Option<&ParsedStoreKitPrice>,
    detected_currencies: &mut BTreeSet<String>,
    currency_sources: &mut Vec<(String, String)>,
    errors: &mut Vec<StoreKitIssue>,
) -> usize {
    let mut offer_count = 0usize;
    let mut seen_offer_ids: BTreeSet<String> = BTreeSet::new();
    let mut windows: Vec<OfferWindow> = Vec::new();

    // Collect (offer_kind, offer_obj)
    let mut offers: Vec<(&str, &serde_json::Map<String, JsonValue>)> = Vec::new();
    if let Some(intro) = sub_obj
        .get("introductoryOffer")
        .and_then(JsonValue::as_object)
    {
        offers.push(("introductoryOffer", intro));
    }
    if let Some(intros) = sub_obj
        .get("introductoryOffers")
        .and_then(JsonValue::as_array)
    {
        for item in intros {
            if let Some(o) = item.as_object() {
                offers.push(("introductoryOffer", o));
            }
        }
    }
    for key in ["adHocOffers", "codeOffers", "winBackOffers"] {
        if let Some(arr) = sub_obj.get(key).and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(o) = item.as_object() {
                    offers.push((key, o));
                }
            }
        }
    }

    for (idx, (kind, o_obj)) in offers.into_iter().enumerate() {
        offer_count += 1;
        let offer_id = json_str_field(o_obj, "offerID")
            .or_else(|| json_str_field(o_obj, "referenceName"))
            .unwrap_or_else(|| format!("{kind}[{idx}]"));

        if let Some(oid) = json_str_field(o_obj, "offerID") {
            if !seen_offer_ids.insert(oid.clone()) {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_duplicate_offer_id".to_string(),
                    product_id: product_id.map(String::from),
                    group_id: group_id.map(String::from),
                    message: format!(
                        "subscription '{pid_label}' declares duplicate offerID '{oid}'"
                    ),
                });
            }
        }

        // paymentMode validation
        let payment_mode = json_str_field(o_obj, "paymentMode");
        match payment_mode.as_deref() {
            Some(m) if VALID_OFFER_PAYMENT_MODES.contains(&m) => {}
            Some(other) => {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_invalid_offer_payment_mode".to_string(),
                    product_id: product_id.map(String::from),
                    group_id: group_id.map(String::from),
                    message: format!(
                        "subscription '{pid_label}' offer '{offer_id}' has invalid paymentMode '{other}'"
                    ),
                });
            }
            None => {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_missing_offer_payment_mode".to_string(),
                    product_id: product_id.map(String::from),
                    group_id: group_id.map(String::from),
                    message: format!(
                        "subscription '{pid_label}' offer '{offer_id}' is missing paymentMode"
                    ),
                });
            }
        }

        // subscriptionPeriod validation
        if let Some(ref sp) = json_str_field(o_obj, "subscriptionPeriod") {
            if !VALID_OFFER_PERIODS.contains(&sp.as_str()) {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_invalid_offer_period".to_string(),
                    product_id: product_id.map(String::from),
                    group_id: group_id.map(String::from),
                    message: format!(
                        "subscription '{pid_label}' offer '{offer_id}' has invalid subscriptionPeriod '{sp}'"
                    ),
                });
            }
        }

        if let Some(np) = o_obj.get("numberOfPeriods").and_then(JsonValue::as_i64) {
            if np < 1 {
                errors.push(StoreKitIssue {
                    severity: StoreKitSeverity::Error,
                    code: "storekit_invalid_offer_periods_count".to_string(),
                    product_id: product_id.map(String::from),
                    group_id: group_id.map(String::from),
                    message: format!(
                        "subscription '{pid_label}' offer '{offer_id}' numberOfPeriods ({np}) must be >= 1"
                    ),
                });
            }
        }

        // Offer price consistency vs paymentMode and base subscription price
        if let Some(raw_op) = json_str_field(o_obj, "displayPrice") {
            match parse_storekit_price(&raw_op) {
                None => {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_invalid_offer_price".to_string(),
                        product_id: product_id.map(String::from),
                        group_id: group_id.map(String::from),
                        message: format!(
                            "subscription '{pid_label}' offer '{offer_id}' has invalid displayPrice '{raw_op}'"
                        ),
                    });
                }
                Some(op) => {
                    if let Some(ref cur) = op.currency {
                        detected_currencies.insert(cur.clone());
                        currency_sources.push((format!("{pid_label}:{offer_id}"), cur.clone()));
                    }
                    if payment_mode.as_deref() == Some("free") && op.scaled_units != 0 {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_free_offer_nonzero_price".to_string(),
                            product_id: product_id.map(String::from),
                            group_id: group_id.map(String::from),
                            message: format!(
                                "subscription '{pid_label}' free offer '{offer_id}' must have 0.00 displayPrice, got '{raw_op}'"
                            ),
                        });
                    } else if matches!(
                        payment_mode.as_deref(),
                        Some("payAsYouGo") | Some("payUpFront")
                    ) && op.scaled_units <= 0
                    {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_paid_offer_zero_price".to_string(),
                            product_id: product_id.map(String::from),
                            group_id: group_id.map(String::from),
                            message: format!(
                                "subscription '{pid_label}' paid offer '{offer_id}' must have displayPrice > 0"
                            ),
                        });
                    }
                    if let Some(bp) = base_price {
                        if payment_mode.as_deref() == Some("payAsYouGo")
                            && op.scaled_units > bp.scaled_units
                        {
                            errors.push(StoreKitIssue {
                                severity: StoreKitSeverity::Error,
                                code: "storekit_offer_price_exceeds_base".to_string(),
                                product_id: product_id.map(String::from),
                                group_id: group_id.map(String::from),
                                message: format!(
                                    "subscription '{pid_label}' offer '{offer_id}' displayPrice ('{raw_op}') exceeds base price ('{}')",
                                    bp.raw
                                ),
                            });
                        }
                    }
                }
            }
        }

        // Offer date window parsing & validation (`startDate` / `endDate`)
        let start_raw = json_str_field(o_obj, "startDate");
        let end_raw = json_str_field(o_obj, "endDate");
        if start_raw.is_some() || end_raw.is_some() {
            let start_ts = match &start_raw {
                Some(s) => match parse_iso8601_timestamp(s) {
                    Some(ts) => Some(ts),
                    None => {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_offer_invalid_date".to_string(),
                            product_id: product_id.map(String::from),
                            group_id: group_id.map(String::from),
                            message: format!(
                                "subscription '{pid_label}' offer '{offer_id}' has invalid startDate '{s}'"
                            ),
                        });
                        None
                    }
                },
                None => Some(i64::MIN / 2),
            };
            let end_ts = match &end_raw {
                Some(e) => match parse_iso8601_timestamp(e) {
                    Some(ts) => Some(ts),
                    None => {
                        errors.push(StoreKitIssue {
                            severity: StoreKitSeverity::Error,
                            code: "storekit_offer_invalid_date".to_string(),
                            product_id: product_id.map(String::from),
                            group_id: group_id.map(String::from),
                            message: format!(
                                "subscription '{pid_label}' offer '{offer_id}' has invalid endDate '{e}'"
                            ),
                        });
                        None
                    }
                },
                None => Some(i64::MAX / 2),
            };

            if let (Some(s_ts), Some(e_ts)) = (start_ts, end_ts) {
                if s_ts >= e_ts {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_offer_invalid_window".to_string(),
                        product_id: product_id.map(String::from),
                        group_id: group_id.map(String::from),
                        message: format!(
                            "subscription '{pid_label}' offer '{offer_id}' startDate must be strictly before endDate"
                        ),
                    });
                } else {
                    windows.push(OfferWindow {
                        label: format!("{kind}:{offer_id}"),
                        start_secs: s_ts,
                        end_secs: e_ts,
                    });
                }
            }
        }
    }

    // Detect overlapping offer windows (half-open/inclusive overlap: s1 < e2 && s2 < e1)
    windows.sort_by_key(|w| (w.start_secs, w.end_secs));
    for i in 0..windows.len() {
        for j in (i + 1)..windows.len() {
            if let (Some(a), Some(b)) = (windows.get(i), windows.get(j)) {
                if a.start_secs < b.end_secs && b.start_secs < a.end_secs {
                    errors.push(StoreKitIssue {
                        severity: StoreKitSeverity::Error,
                        code: "storekit_offer_window_overlap".to_string(),
                        product_id: product_id.map(String::from),
                        group_id: group_id.map(String::from),
                        message: format!(
                            "subscription '{pid_label}' has overlapping offer windows between '{}' and '{}'",
                            a.label, b.label
                        ),
                    });
                }
            }
        }
    }

    offer_count
}
