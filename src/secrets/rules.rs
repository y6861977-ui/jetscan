//! Правила для ключей провайдеров.
//! Без regex: ручные матчеры «префикс + алфавит + длина + границы слова».

use super::code::{
    CHECK_TRIGGERS, FALLBACK_TRIGGERS, KEY_TRIGGERS, find_fallback_secret,
    find_hardcoded_crypto_key, find_password_check,
};
use super::{Confidence, Hit, Rule, RuleInfo, Span};
use crate::hash;
use crate::secrets::bip39_wordlist::WORDS;
use std::sync::OnceLock;

/// Без каких литералов правило не может сработать на строке (T9.3, P1).
///
/// Префильтр один раз проходит по строке и запускает только правила, чей литерал в ней
/// есть. Инвариант: если матчер вернул участок, то строка содержит хотя бы один литерал
/// из `literals` и не короче `min_len`. Не уверен — `ALWAYS` (правило работает на каждой
/// строке): префильтр открывается, а не молча пропускает.
#[derive(Clone, Copy, Debug)]
pub struct Triggers {
    /// Хотя бы один должен быть в строке. Пусто — правило запускается всегда.
    pub literals: &'static [&'static str],
    /// Сравнивать литералы без учёта регистра ASCII.
    pub ignore_case: bool,
    /// Самая короткая находка правила, в байтах: строка короче — правило не нужно.
    pub min_len: usize,
}

impl Triggers {
    /// Нет литерала — правило работает на каждой строке.
    pub const ALWAYS: Triggers = Triggers {
        literals: &[],
        ignore_case: false,
        min_len: 0,
    };

    const fn any(literals: &'static [&'static str]) -> Triggers {
        Triggers {
            literals,
            ignore_case: false,
            min_len: 0,
        }
    }
}

/// Таблица правил: у каждого правила рядом — его литералы-триггеры. Макрос раскладывает
/// её в `RULES` (контракт `Rule` из `mod.rs` не меняется) и `TRIGGERS` в том же порядке.
macro_rules! rules {
    ($({ $id:literal, $name:literal, $confidence:ident, $find:ident, $triggers:expr $(,)? }),* $(,)?) => {
        const RULE_COUNT: usize = [$($id),*].len();
        static RULES: [Rule; RULE_COUNT] = [$(
            Rule {
                info: RuleInfo {
                    id: $id,
                    name: $name,
                    confidence: Confidence::$confidence,
                },
                find: $find,
            }
        ),*];
        static TRIGGERS: [Triggers; RULE_COUNT] = [$($triggers),*];
    };
}

rules! {
    { "aws-access-key", "AWS Access Key ID", High, find_aws_access_key,
        Triggers::any(&["AKIA", "ASIA"]) },
    { "aws-secret-key", "AWS Secret Access Key", High, find_aws_secret_key,
        Triggers { literals: &["aws_secret_access_key"], ignore_case: true, min_len: 0 } },
    { "github-token", "GitHub Token", High, find_github_token,
        Triggers::any(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]) },
    { "gitlab-token", "GitLab Token", High, find_gitlab_token, Triggers::any(&["glpat-"]) },
    { "slack-token", "Slack Token", High, find_slack_token,
        Triggers::any(&["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-"]) },
    { "slack-webhook", "Slack Incoming Webhook", High, find_slack_webhook,
        Triggers::any(&["https://hooks.slack.com/services/"]) },
    { "stripe-live", "Stripe Live Key", High, find_stripe_live,
        Triggers::any(&["sk_live_", "rk_live_"]) },
    { "google-api", "Google API Key", High, find_google_api, Triggers::any(&["AIza"]) },
    // `sk-proj-`, `sk-svcacct-`, `sk-admin-` и `sk-` + 48 — все содержат `sk-`.
    { "openai", "OpenAI API Key", High, find_openai, Triggers::any(&["sk-"]) },
    { "anthropic", "Anthropic API Key", High, find_anthropic, Triggers::any(&["sk-ant-"]) },
    { "huggingface-token", "Hugging Face Access Token", High, find_huggingface_token,
        Triggers::any(&["hf_"]) },
    { "groq-api-key", "Groq API Key", High, find_groq_api_key, Triggers::any(&["gsk_"]) },
    { "replicate-token", "Replicate API Token", Medium, find_replicate_token,
        Triggers::any(&["r8_"]) },
    { "perplexity-api-key", "Perplexity API Key", High, find_perplexity_api_key,
        Triggers::any(&["pplx-"]) },
    { "xai-api-key", "xAI API Key", High, find_xai_api_key, Triggers::any(&["xai-"]) },
    { "resend-api-key", "Resend API Key", High, find_resend_api_key, Triggers::any(&["re_"]) },
    { "sendgrid-api-key", "SendGrid API Key", High, find_sendgrid_api_key,
        Triggers::any(&["SG."]) },
    { "twilio-api-key", "Twilio API Key SID", Medium, find_twilio_api_key,
        Triggers::any(&["SK"]) },
    { "mailgun-api-key", "Mailgun API Key", High, find_mailgun_api_key,
        Triggers::any(&["key-"]) },
    // Литерала нет; обязательна точка между частями. Кратчайший токен:
    // 23 (id) + `.` + 6 + `.` + 27 = 58 байт.
    { "discord-bot-token", "Discord Bot Token", High, find_discord_bot_token,
        Triggers { literals: &["."], ignore_case: false, min_len: 58 } },
    { "shopify-access-token", "Shopify Access Token", High, find_shopify_access_token,
        Triggers::any(&["shpat_", "shpca_", "shppa_", "shpss_"]) },
    { "npm-token", "npm Token", High, find_npm_token, Triggers::any(&["npm_"]) },
    { "pypi-token", "PyPI Token", High, find_pypi_token,
        Triggers::any(&["pypi-AgEIcHlwaS5vcmc"]) },
    // Литерала нет; обязательно `:`. Кратчайший токен: 8 цифр + `:` + 35 = 44 байта.
    { "telegram-bot", "Telegram Bot Token", High, find_telegram_bot,
        Triggers { literals: &[":"], ignore_case: false, min_len: 44 } },
    { "private-key", "Private Key", High, find_private_key, Triggers::any(&["-----BEGIN "]) },
    { "url-credentials", "Password in URL", Medium, find_url_credentials,
        Triggers::any(&["://"]) },
    { "digitalocean-token", "DigitalOcean Token", High, find_digitalocean_token,
        Triggers::any(&["dop_v1_", "doo_v1_", "dor_v1_"]) },
    // Секретный ключ Supabase нового формата: обходит RLS, место ему только на сервере.
    // `sb_publishable_…` создан для браузера и находкой не является.
    { "supabase-secret", "Supabase Secret Key", High, find_supabase_secret,
        Triggers::any(&["sb_secret_"]) },
    // Крипто-кошельки: ключи и сид-фразы. gitleaks/TruffleHog/GitHub secret scanning их
    // пропускают (сверка рынка, 2026). Детект бесплатный — это «движок осведомлённости»;
    // утёкший ключ кошелька нельзя отозвать, деньги уводят ботами за секунды.
    { "evm-private-key", "EVM private key (0x)", High, find_evm_private_key,
        Triggers::any(&["0x", "0X"]) },
    // Голый 64-hex совпадает по форме с tx hash / keccak / storage slot: только рядом с
    // ключевым словом, с энтропией и без web3-«шумовых» слов на строке.
    { "evm-private-key-context", "EVM private key (bare hex)", Medium,
        find_evm_private_key_context,
        Triggers { literals: EVM_CONTEXT_WORDS, ignore_case: true, min_len: 64 } },
    // Сид-фраза BIP-39: 12/24 слова из списка 2048 + верная контрольная сумма (near-proof
    // настоящего кошелька). Литерала нет — правило работает на каждой строке от 47 байт.
    { "crypto-seed-phrase", "Crypto wallet seed phrase (BIP-39)", High, find_seed_phrase,
        Triggers { literals: &[], ignore_case: false, min_len: 47 } },
    // Публичные тестовые мнемоники (Hardhat `test … junk`, `abandon … about`): не находка
    // по деньгам, но стоит знать — info, не critical.
    { "crypto-test-mnemonic", "Public test mnemonic", Low, find_test_mnemonic,
        Triggers { literals: &["junk", "abandon", "about", "art"], ignore_case: true, min_len: 47 } },
    // Keypair из Solana CLI / Phantom export: JSON-массив ровно из 64 чисел 0..=255.
    { "solana-keypair", "Solana keypair (JSON byte array)", High, find_solana_keypair,
        Triggers { literals: &["["], ignore_case: false, min_len: 0 } },
    // Приватный ключ Solana (base58, 87–88): контекст + энтропия (чек-суммы в формате нет).
    { "solana-private-key", "Solana private key (base58)", Medium, find_solana_private_key,
        Triggers { literals: SOLANA_CONTEXT_WORDS, ignore_case: true, min_len: 0 } },
    // RPC-ключ в URL: Infura `…infura.io/v3/<32 hex>`, Alchemy `…g.alchemy.com/v2/<key>`
    // и API-ключ Alchemy `alch_`/`alcht_`.
    { "infura-key", "Infura RPC project key", High, find_infura_key,
        Triggers::any(&["infura.io/v3/", "infura.io/ws/v3/"]) },
    { "alchemy-key", "Alchemy API key", High, find_alchemy_key,
        Triggers::any(&["g.alchemy.com/v2/", "alch_", "alcht_"]) },
    // Самопроверяемые по base58check (near-zero FP): Bitcoin WIF и HD master key xprv.
    { "bitcoin-wif", "Bitcoin private key (WIF)", High, find_bitcoin_wif,
        Triggers { literals: &[], ignore_case: false, min_len: 51 } },
    { "hd-master-key", "HD wallet master key (xprv)", High, find_hd_master_key,
        Triggers::any(&["xprv"]) },
    // Секреты, видные по коду, а не по формату (`code.rs`). В конце таблицы: правило провайдера
    // на том же значении остаётся первым.
    { "hardcoded-crypto-key", "Hardcoded signing or encryption key", Medium,
        find_hardcoded_crypto_key, Triggers::any(KEY_TRIGGERS) },
    { "fallback-secret", "Hardcoded fallback for a secret", Medium, find_fallback_secret,
        Triggers { literals: FALLBACK_TRIGGERS, ignore_case: true, min_len: 0 } },
    { "hardcoded-password-check", "Password checked against a hardcoded value", Low,
        find_password_check,
        Triggers { literals: CHECK_TRIGGERS, ignore_case: true, min_len: 0 } },
}

// Маска кандидатов — u128: правил не больше 128 (иначе — не компилируется).
const _: () = assert!(RULE_COUNT <= 128);

/// Все правила. Порядок стабилен (влияет на порядок находок в отчёте).
pub fn all() -> &'static [Rule] {
    &RULES
}

/// Триггеры правил, в том же порядке, что `all()`.
pub fn triggers() -> &'static [Triggers] {
    &TRIGGERS
}

/// Для каждого первого байта — литералы, которые с него начинаются: (литерал, № правила,
/// без учёта регистра). Строится один раз из `TRIGGERS`.
struct TriggerTable {
    by_first: Vec<Vec<(&'static [u8], usize, bool)>>,
    /// Правила без литералов — работают на каждой строке.
    always: u128,
    /// (минимальная длина строки, бит правила) — только для правил с `min_len > 0`.
    min_len: Vec<(usize, u128)>,
}

impl TriggerTable {
    fn new(triggers: &[Triggers]) -> TriggerTable {
        assert!(triggers.len() <= 128, "candidate mask holds 128 rules");
        let mut table = TriggerTable {
            by_first: vec![Vec::new(); 256],
            always: 0,
            min_len: Vec::new(),
        };
        for (index, rule) in triggers.iter().enumerate() {
            let bit = 1u128 << index;
            if rule.min_len > 0 {
                table.min_len.push((rule.min_len, bit));
            }
            // Нет литералов или есть пустой (он совпадает с любой строкой) — всегда.
            if rule.literals.is_empty() || rule.literals.iter().any(|l| l.is_empty()) {
                table.always |= bit;
                continue;
            }
            for literal in rule.literals.iter().map(|l| l.as_bytes()) {
                let first = literal[0];
                if rule.ignore_case {
                    let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
                    table.by_first[lower as usize].push((literal, index, true));
                    if upper != lower {
                        table.by_first[upper as usize].push((literal, index, true));
                    }
                } else {
                    table.by_first[first as usize].push((literal, index, false));
                }
            }
        }
        table
    }

    fn candidates(&self, line: &str) -> u128 {
        let bytes = line.as_bytes();
        let mut mask = self.always;
        for (at, &byte) in bytes.iter().enumerate() {
            for &(literal, index, ignore_case) in &self.by_first[byte as usize] {
                if let Some(window) = bytes.get(at..at + literal.len())
                    && (if ignore_case {
                        window.eq_ignore_ascii_case(literal)
                    } else {
                        window == literal
                    })
                {
                    mask |= 1 << index;
                }
            }
        }
        // Слишком короткая строка не вместит находку правила.
        for &(min_len, bit) in &self.min_len {
            if bytes.len() < min_len {
                mask &= !bit;
            }
        }
        mask
    }
}

fn trigger_table() -> &'static TriggerTable {
    static TABLE: OnceLock<TriggerTable> = OnceLock::new();
    TABLE.get_or_init(|| TriggerTable::new(&TRIGGERS))
}

/// Какие правила стоит запускать на строке: бит `i` — правило `all()[i]`.
/// Один проход по байтам строки.
pub fn candidates(line: &str) -> u128 {
    trigger_table().candidates(line)
}

/// Тесты: префильтр на этой строке ничего не теряет — каждое сработавшее правило отмечено
/// в маске, и итог совпадает с прогоном всех правил. Зовётся из хелперов всех тестов правил,
/// так что каждый их пример заодно проверяет префильтр.
#[cfg(test)]
fn assert_prefilter_agrees(line: &str) {
    let mask = candidates(line);
    for (index, rule) in RULES.iter().enumerate() {
        assert!(
            (rule.find)(line).is_empty() || mask & (1 << index) != 0,
            "prefilter would skip {} on {line:?}",
            rule.info.id
        );
    }
    assert_eq!(
        scan_line(7, line),
        super::scan_line(&RULES, 7, line),
        "{line:?}"
    );
}

/// То же, что `secrets::scan_line(all(), line_no, line)` — те же находки в том же порядке, —
/// но запускает только правила, чьи литералы есть в строке.
pub fn scan_line(line_no: usize, line: &str) -> Vec<Hit> {
    let mask = candidates(line);
    if mask == 0 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (index, rule) in RULES.iter().enumerate() {
        if mask & (1 << index) != 0 {
            hits.extend(super::scan_line(std::slice::from_ref(rule), line_no, line));
        }
    }
    hits
}

/// Известная заглушка/пример, а не настоящий секрет
/// (`AKIAIOSFODNN7EXAMPLE`, `xxxx...`, `<your-key>`, `changeme`, ...).
pub fn is_placeholder(candidate: &str) -> bool {
    let candidate = candidate.trim_matches(|c: char| c.is_ascii_whitespace() || "'\"`".contains(c));
    let lower = candidate.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "changeme"
        || lower.contains("<your-key>")
        || lower.contains("<your_key>")
        || lower.contains("placeholder")
        || lower.contains("changeme")
    {
        return true;
    }

    if candidate.strip_prefix("AKIA") == Some("IOSFODNN7EXAMPLE") {
        return true;
    }

    // Шаблоны подстановки (`${DB_PASS}`, `$DB_PASS`, `{{ .pass }}`, `%PASS%`, `<pass>`)
    // и слова-заглушки из документации (`user:password@host`).
    if candidate.chars().count() < 3
        || candidate.starts_with('$')
        || (candidate.starts_with('{') && candidate.ends_with('}'))
        || candidate.contains("${")
        || candidate.contains("{{")
        || (candidate.len() > 2 && candidate.starts_with('%') && candidate.ends_with('%'))
        || (candidate.starts_with('<') && candidate.ends_with('>'))
        || matches!(
            lower.as_str(),
            "password" | "passwd" | "pass" | "pwd" | "secret" | "token" | "pa55word"
        )
        || candidate.bytes().all(|byte| byte == b'*')
    {
        return true;
    }

    let payload = [
        "github_pat_",
        "sk_live_",
        "rk_live_",
        "sk-proj-",
        "sk-ant-",
        "re_",
        "SG.",
        "SK",
        "key-",
        "shpat_",
        "shpss_",
        "shpca_",
        "shppa_",
        "pplx-",
        "gsk_",
        "xai-",
        "hf_",
        "r8_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "xapp-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "npm_",
        "AIza",
        "AKIA",
        "ASIA",
        "pypi-AgEIcHlwaS5vcmc",
    ]
    .iter()
    .find_map(|prefix| candidate.strip_prefix(prefix))
    .or_else(|| candidate.rsplit_once(':').map(|(_, payload)| payload))
    .unwrap_or(candidate);
    // После префикса — слово-заглушка (`ghp_secret`, `sk_live_token`, `glpat-yourtoken`).
    let payload_lower = payload.to_ascii_lowercase();
    if matches!(
        payload_lower.trim_matches(|c: char| !c.is_ascii_alphanumeric()),
        "secret"
            | "token"
            | "password"
            | "key"
            | "yourtoken"
            | "your_token"
            | "yourkey"
            | "your_key"
            | "example"
            | "dummy"
            | "fake"
            | "test"
            | "redacted"
    ) {
        return true;
    }
    let significant: Vec<char> = payload
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    // `xxx` и длиннее: в документации пишут и `ghp_xxx`, и `xxxxxxxx`.
    significant.len() >= 3 && significant.iter().all(|c| matches!(c, 'x' | 'X'))
}

fn find_aws_access_key(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "AKIA", 16, is_upper_or_digit, &mut spans);
    add_fixed_prefixed(line, "ASIA", 16, is_upper_or_digit, &mut spans);
    sorted(spans)
}

fn find_aws_secret_key(line: &str) -> Vec<Span> {
    // One pass over the label. A 40-character run is exactly what
    // `find_labeled_value(…, 40, …)` accepted before (a longer run fails its boundary
    // check, a shorter one its character check).
    // S3-compatible services (DigitalOcean Spaces, MinIO, Wasabi, …) reuse the AWS variable
    // names with secrets of other lengths. Off the 40-character format the value must look
    // random (lower + upper + digit) and carry no placeholder words.
    let mut spans = find_labeled_run(line, "aws_secret_access_key", is_base64_character);
    spans.retain(|span| {
        let value = &line[span.start..span.end];
        if value.len() == 40 {
            return !is_placeholder(value);
        }
        let lower = value.to_ascii_lowercase();
        (20..=64).contains(&value.len())
            && has_lower_upper_digit(value)
            && ![
                "your", "example", "sample", "secret", "access", "dummy", "fake", "test",
                "replace", "insert", "change",
            ]
            .iter()
            .any(|word| lower.contains(word))
            && !is_placeholder(value)
    });
    sorted(spans)
}

/// `label` (case-insensitive) `=`/`:` value, where the value is the whole run of `allowed`
/// bytes (any length), terminated by its quote or a token boundary.
fn find_labeled_run(line: &str, label: &str, allowed: fn(u8) -> bool) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for label_start in ascii_case_insensitive_positions(line, label) {
        if !left_boundary(line, label_start) {
            continue;
        }
        let mut cursor = label_start + label.len();
        if bytes
            .get(cursor)
            .is_some_and(|byte| is_token_character(*byte as char))
        {
            continue;
        }
        if matches!(bytes.get(cursor), Some(b'\'' | b'"')) {
            cursor += 1;
        }
        skip_ascii_whitespace(bytes, &mut cursor);
        if !matches!(bytes.get(cursor), Some(b'=' | b':')) {
            continue;
        }
        cursor += 1;
        skip_ascii_whitespace(bytes, &mut cursor);
        let quote = match bytes.get(cursor) {
            Some(b'\'' | b'"') => {
                cursor += 1;
                Some(bytes[cursor - 1])
            }
            _ => None,
        };
        let start = cursor;
        let end = ascii_run_end(bytes, start, allowed);
        let terminated = match quote {
            Some(quote) => bytes.get(end) == Some(&quote),
            None => right_boundary_for(line, end, allowed),
        };
        if end > start && terminated {
            spans.push(Span { start, end });
        }
    }
    spans
}

fn find_github_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        add_fixed_prefixed(line, prefix, 36, is_ascii_alphanumeric, &mut spans);
    }
    add_fixed_prefixed(line, "github_pat_", 82, is_urlsafe, &mut spans);
    sorted(spans)
}

fn find_gitlab_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_variable_prefixed(line, "glpat-", 20, 255, is_urlsafe, &mut spans);
    spans
}

fn find_slack_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-"] {
        add_variable_prefixed(line, prefix, 20, 255, is_slack_character, &mut spans);
    }
    sorted(spans)
}

fn find_slack_webhook(line: &str) -> Vec<Span> {
    const PREFIX: &str = "https://hooks.slack.com/services/";
    let bytes = line.as_bytes();
    let mut spans = Vec::new();

    for (start, _) in line.match_indices(PREFIX) {
        if !left_boundary(line, start) {
            continue;
        }

        let team_start = start + PREFIX.len();
        let team_end = ascii_run_end(bytes, team_start, is_ascii_alphanumeric);
        if !(9..=32).contains(&(team_end - team_start))
            || bytes.get(team_start) != Some(&b'T')
            || bytes.get(team_end) != Some(&b'/')
        {
            continue;
        }

        let service_start = team_end + 1;
        let service_end = ascii_run_end(bytes, service_start, is_ascii_alphanumeric);
        if !(9..=32).contains(&(service_end - service_start))
            || bytes.get(service_start) != Some(&b'B')
            || bytes.get(service_end) != Some(&b'/')
        {
            continue;
        }

        let secret_start = service_end + 1;
        let end = ascii_run_end(bytes, secret_start, is_urlsafe);
        if !(20..=128).contains(&(end - secret_start))
            || bytes.get(end) == Some(&b'/')
            || !right_boundary_for(line, end, is_urlsafe)
            || is_placeholder(&line[secret_start..end])
        {
            continue;
        }

        spans.push(Span { start, end });
    }

    sorted(spans)
}

fn find_stripe_live(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_variable_prefixed(line, "sk_live_", 24, 255, is_ascii_alphanumeric, &mut spans);
    add_variable_prefixed(line, "rk_live_", 24, 255, is_ascii_alphanumeric, &mut spans);
    sorted(spans)
}

fn find_google_api(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "AIza", 35, is_urlsafe, &mut spans);
    spans
}

fn find_openai(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for prefix in ["sk-proj-", "sk-svcacct-", "sk-admin-"] {
        add_variable_prefixed(line, prefix, 20, 512, is_urlsafe, &mut spans);
    }
    add_fixed_prefixed(line, "sk-", 48, is_ascii_alphanumeric, &mut spans);
    sorted(spans)
}

fn find_anthropic(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_variable_prefixed(line, "sk-ant-", 20, 512, is_urlsafe, &mut spans);
    spans
}

// Форматы ИИ-провайдеров (B1). Источники — открытые правила gitleaks/trufflehog
// и документация провайдеров; ссылки — в комментарии у каждого правила.

/// Hugging Face: `hf_` + 34 буквы/цифры. trufflehog `huggingface.go`:
/// `hf_[a-zA-Z0-9]{34}`; gitleaks `huggingface-access-token`: `hf_` + 34 буквы.
/// Тело случайное — в нём есть и строчные, и заглавные (вероятность обратного ~2^-34);
/// без этой проверки `hf_` + слитный идентификатор ровно в 34 символа был бы находкой.
fn find_huggingface_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "hf_", 34, is_ascii_alphanumeric, &mut spans);
    spans.retain(|span| has_lower_and_upper(&line[span.start + 3..span.end]));
    spans
}

/// Groq: `gsk_` + 52 буквы/цифры (trufflehog `groq.go`: `gsk_[a-zA-Z0-9]{52}`).
fn find_groq_api_key(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "gsk_", 52, is_ascii_alphanumeric, &mut spans);
    spans
}

/// Replicate: 40 символов, начинается с `r8_` (документация Replicate),
/// алфавит тела — `[0-9A-Za-z_-]` (trufflehog `replicate.go`). Префикс короткий,
/// а `_` входит в алфавит — без смешанного регистра это ловило бы snake_case
/// (`r8_` + имя переменной ровно в 37 символов). Поэтому Medium.
fn find_replicate_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "r8_", 37, is_urlsafe, &mut spans);
    spans.retain(|span| has_lower_and_upper(&line[span.start + 3..span.end]));
    spans
}

/// Perplexity: `pplx-` + 48 букв/цифр (gitleaks `perplexity-api-key`).
fn find_perplexity_api_key(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "pplx-", 48, is_ascii_alphanumeric, &mut spans);
    spans
}

/// xAI: `xai-` + 80 символов `[0-9a-zA-Z_]` (trufflehog `xai.go`).
fn find_xai_api_key(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "xai-", 80, is_alphanumeric_or_underscore, &mut spans);
    spans
}

fn find_resend_api_key(line: &str) -> Vec<Span> {
    const PREFIX: &str = "re_";
    let bytes = line.as_bytes();
    let mut spans = Vec::new();

    for (start, _) in line.match_indices(PREFIX) {
        if !left_boundary(line, start) {
            continue;
        }
        let body_start = start + PREFIX.len();

        // Current format: `re_` + 8 base58 + `_` + 24 base58.
        let first_end = body_start + 8;
        let end = first_end + 1 + 24;
        if bytes
            .get(body_start..first_end)
            .is_some_and(|part| part.iter().copied().all(is_base58))
            && bytes.get(first_end) == Some(&b'_')
            && bytes
                .get(first_end + 1..end)
                .is_some_and(|part| part.iter().copied().all(is_base58))
            && right_boundary_for(line, end, is_base58)
            && !is_placeholder(&line[start..end])
        {
            spans.push(Span { start, end });
            continue;
        }

        // Legacy keys had only the prefix and an opaque mixed-case body.
        // Ревью: без слова `resend` в строке это ловит идентификаторы
        // (`re_IPv4Address6Pattern`) — формат не документирован, нужен контекст.
        let end = ascii_run_end(bytes, body_start, is_ascii_alphanumeric);
        let body = &line[body_start..end];
        if mentions(line, "resend")
            && (16..=64).contains(&body.len())
            && has_lower_upper_digit(body)
            && right_boundary_for(line, end, is_ascii_alphanumeric)
            && !is_placeholder(&line[start..end])
        {
            spans.push(Span { start, end });
        }
    }

    sorted(spans)
}

fn find_sendgrid_api_key(line: &str) -> Vec<Span> {
    const PREFIX: &str = "SG.";
    let bytes = line.as_bytes();
    let mut spans = Vec::new();

    for (start, _) in line.match_indices(PREFIX) {
        if !left_boundary(line, start) {
            continue;
        }
        let first_start = start + PREFIX.len();
        let first_end = first_start + 22;
        let second_start = first_end + 1;
        let end = second_start + 43;
        if bytes
            .get(first_start..first_end)
            .is_some_and(|part| part.iter().copied().all(is_urlsafe))
            && bytes.get(first_end) == Some(&b'.')
            && bytes
                .get(second_start..end)
                .is_some_and(|part| part.iter().copied().all(is_urlsafe))
            && right_boundary_for(line, end, is_urlsafe)
            && !is_placeholder(&line[start..end])
        {
            spans.push(Span { start, end });
        }
    }

    sorted(spans)
}

fn find_twilio_api_key(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    // SID у Twilio — строчный hex; `SK` + верхний регистр — не он.
    add_fixed_prefixed(line, "SK", 32, is_lower_hex, &mut spans);
    spans
}

fn find_mailgun_api_key(line: &str) -> Vec<Span> {
    // `key-` + 32 hex — это и любой md5 в ключе кэша (`key-d41d8cd9...`).
    // Без контекста Mailgun (`mailgun`, basic auth `api:key-...`, `("api", "key-...")`)
    // не репортим: ложная тревога с high хуже пропуска легаси-формата.
    // Сначала дешёвая проверка: без `key-` нечего искать (профайлер B2: правило было самым
    // дорогим — три перевода всей строки в нижний регистр на КАЖДОЙ строке истории).
    if !line.contains("key-") {
        return Vec::new();
    }
    let lower = line.to_ascii_lowercase();
    if !(lower.contains("mailgun")
        || line.contains("api:key-")
        || lower.contains("\"api\"")
        || lower.contains("'api'"))
    {
        return Vec::new();
    }
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "key-", 32, is_ascii_hex, &mut spans);
    spans
}

fn find_digitalocean_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for prefix in ["dop_v1_", "doo_v1_", "dor_v1_"] {
        add_fixed_prefixed(line, prefix, 64, is_ascii_hex, &mut spans);
    }
    sorted(spans)
}

/// Supabase: `sb_secret_` + тело в алфавите base64url (документация Supabase API keys; длина
/// тела у настоящих ключей ~31). Минимум 20 и заглушки отсекаются, как в WEB-SUPABASE-005.
fn find_supabase_secret(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_variable_prefixed(line, "sb_secret_", 20, 512, is_urlsafe, &mut spans);
    // Заглушку проверяем по телу без префикса (`sb_secret_xxxx…`), как WEB-SUPABASE-005.
    spans.retain(|span| !is_placeholder(&line[span.start + "sb_secret_".len()..span.end]));
    spans
}

// --- Крипто-кошельки --------------------------------------------------------
// Классы, которые gitleaks/TruffleHog/GitHub secret scanning не ловят (сверка рынка 2026):
// приватные ключи EVM/Solana/Bitcoin, сид-фразы BIP-39, RPC-ключи Infura/Alchemy.

/// Слова-контекст: рядом с ними голый 64-hex — вероятный приватный ключ, а не хеш.
const EVM_CONTEXT_WORDS: &[&str] = &[
    "private", "privkey", "wallet", "signer", "mnemonic", "deployer", "secret",
];
/// Контекст для base58-ключа Solana.
const SOLANA_CONTEXT_WORDS: &[&str] = &[
    "solana", "keypair", "secret", "private", "wallet", "signer", "anchor",
];
/// Web3-шум: эти слова означают, что 64-hex — это хеш/слот/корень, а не ключ. Вето.
const WEB3_VETO_WORDS: &[&str] = &[
    "keccak",
    "sha256",
    "sha3",
    "merkle",
    "bytes32",
    "calldata",
    "slot",
    "hash",
    "digest",
    "root",
    "selector",
    "commitment",
    "nullifier",
    "blockhash",
    "txhash",
    "txid",
    "blocknumber",
];
/// Публичные тестовые мнемоники: деньгами не владеют, их репортит только `crypto-test-mnemonic`.
const TEST_MNEMONICS: &[&str] = &[
    "test test test test test test test test test test test junk",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
];

fn mentions_any(lower_line: &str, words: &[&str]) -> bool {
    words.iter().any(|word| lower_line.contains(word))
}

/// Сколько разных байтов в строке. Дёшево и без float: отсекает `0x0000…`, `dead`×16,
/// `1111…` — у которых мало уникальных символов, в отличие от настоящего ключа.
fn distinct_bytes(value: &str) -> usize {
    let mut seen = [false; 256];
    let mut count = 0;
    for &byte in value.as_bytes() {
        if !seen[byte as usize] {
            seen[byte as usize] = true;
            count += 1;
        }
    }
    count
}

/// EVM private key: `0x` + ровно 64 hex. High. Вето по web3-шуму (tx hash, keccak,
/// bytes32 — та же форма) и отсев низкоэнтропийных заглушек.
fn find_evm_private_key(line: &str) -> Vec<Span> {
    let lower = line.to_ascii_lowercase();
    if mentions_any(&lower, WEB3_VETO_WORDS) {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for prefix in ["0x", "0X"] {
        for (start, _) in line.match_indices(prefix) {
            if !left_boundary(line, start) {
                continue;
            }
            let body_start = start + 2;
            let end = body_start + 64;
            let Some(body) = bytes.get(body_start..end) else {
                continue;
            };
            if body.iter().copied().all(is_ascii_hex) && right_boundary_for(line, end, is_ascii_hex)
            {
                let hex = &line[body_start..end];
                if distinct_bytes(hex) >= 8 && !is_placeholder(hex) {
                    spans.push(Span { start, end });
                }
            }
        }
    }
    sorted(spans)
}

/// Голый 64-hex как приватный ключ: только рядом с ключевым словом, с энтропией и без
/// web3-шума. Та же форма, что tx hash, поэтому Medium и жёсткие ворота.
fn find_evm_private_key_context(line: &str) -> Vec<Span> {
    let lower = line.to_ascii_lowercase();
    if !mentions_any(&lower, EVM_CONTEXT_WORDS) || mentions_any(&lower, WEB3_VETO_WORDS) {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if is_ascii_hex(bytes[start]) && left_boundary(line, start) {
            let end = ascii_run_end(bytes, start, is_ascii_hex);
            if end - start == 64 && right_boundary(line, end) {
                let hex = &line[start..end];
                if distinct_bytes(hex) >= 10 && !is_placeholder(hex) {
                    spans.push(Span { start, end });
                }
                start = end;
                continue;
            }
            start = end.max(start + 1);
            continue;
        }
        start += 1;
    }
    sorted(spans)
}

/// Все слова одного регистра (ASCII-строчные) в строке, как (начало, конец) в байтах.
fn lowercase_words(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut words = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_lowercase() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_lowercase() {
                i += 1;
            }
            words.push((start, i));
        } else {
            i += 1;
        }
    }
    words
}

/// Индекс слова в списке BIP-39 (позиция = 11-битный код). `None` — слова нет в списке.
fn bip39_index(word: &str) -> Option<usize> {
    WORDS.binary_search(&word).ok()
}

/// Контрольная сумма BIP-39 верна: первые ENT/32 бит SHA-256(энтропии) совпадают с
/// хвостовыми битами фразы. 12 слов → ENT=128, CS=4; 24 → ENT=256, CS=8.
fn mnemonic_checksum_ok(words: &[&str]) -> bool {
    let count = words.len();
    if count != 12 && count != 24 {
        return false;
    }
    let total_bits = count * 11;
    let cs_bits = total_bits / 33;
    let ent_bits = total_bits - cs_bits;
    let mut bits: Vec<bool> = Vec::with_capacity(total_bits);
    for word in words {
        let Some(index) = bip39_index(word) else {
            return false;
        };
        for shift in (0..11).rev() {
            bits.push((index >> shift) & 1 == 1);
        }
    }
    let mut entropy = vec![0u8; ent_bits / 8];
    for (i, bit) in bits[..ent_bits].iter().enumerate() {
        if *bit {
            entropy[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    let digest = hash::sha256(&entropy);
    (0..cs_bits).all(|i| {
        let expected = (digest[i / 8] >> (7 - (i % 8))) & 1 == 1;
        bits[ent_bits + i] == expected
    })
}

fn is_test_mnemonic(phrase: &str) -> bool {
    TEST_MNEMONICS.contains(&phrase)
}

/// Сид-фраза BIP-39: 12/24 слова из списка подряд (через пробелы) с верной контрольной
/// суммой. Известные тестовые мнемоники отдаёт не сюда, а `crypto-test-mnemonic`.
fn find_seed_phrase(line: &str) -> Vec<Span> {
    let words = lowercase_words(line);
    if words.len() < 12 {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    // Соседние слова во фразе: между ними только пробелы/табы (не запятая, не кавычка).
    let adjacent = |a_end: usize, b_start: usize| {
        a_end < b_start
            && bytes[a_end..b_start]
                .iter()
                .all(|&c| c == b' ' || c == b'\t')
    };
    let mut spans = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let mut j = i;
        while j + 1 < words.len() && adjacent(words[j].1, words[j + 1].0) {
            j += 1;
        }
        let run = &words[i..=j];
        let mut k = 0;
        while k < run.len() {
            let mut consumed = 0;
            for &len in &[24usize, 12usize] {
                if k + len > run.len() {
                    continue;
                }
                let window = &run[k..k + len];
                let text: Vec<&str> = window.iter().map(|&(s, e)| &line[s..e]).collect();
                if mnemonic_checksum_ok(&text) {
                    let start = window[0].0;
                    let end = window[len - 1].1;
                    if !is_test_mnemonic(&line[start..end]) {
                        spans.push(Span { start, end });
                    }
                    consumed = len;
                    break;
                }
            }
            k += consumed.max(1);
        }
        i = j + 1;
    }
    sorted(spans)
}

/// Известные публичные тестовые мнемоники — info, а не находка по деньгам.
fn find_test_mnemonic(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for mnemonic in TEST_MNEMONICS {
        let mut from = 0;
        while let Some(rel) = line[from..].find(mnemonic) {
            let start = from + rel;
            let end = start + mnemonic.len();
            if left_boundary(line, start) && right_boundary(line, end) {
                spans.push(Span { start, end });
            }
            from = start + 1;
        }
    }
    sorted(spans)
}

/// Keypair из Solana CLI (`id.json`) / экспорта Phantom: JSON-массив ровно из 64 чисел 0..=255.
fn find_solana_keypair(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for (open, _) in line.match_indices('[') {
        let mut i = open + 1;
        let mut count = 0usize;
        let mut ok = true;
        loop {
            while matches!(bytes.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
            let num_start = i;
            while matches!(bytes.get(i), Some(b) if b.is_ascii_digit()) {
                i += 1;
            }
            if i == num_start {
                ok = false;
                break;
            }
            match line[num_start..i].parse::<u32>() {
                Ok(value) if value <= 255 => count += 1,
                _ => {
                    ok = false;
                    break;
                }
            }
            while matches!(bytes.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
            match bytes.get(i) {
                Some(b',') => i += 1,
                Some(b']') => break,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && count == 64 && bytes.get(i) == Some(&b']') {
            spans.push(Span {
                start: open,
                end: i + 1,
            });
        }
    }
    sorted(spans)
}

/// Приватный ключ Solana: base58, 87–88 символов (чек-суммы в формате нет) — контекст + энтропия.
fn find_solana_private_key(line: &str) -> Vec<Span> {
    let lower = line.to_ascii_lowercase();
    if !mentions_any(&lower, SOLANA_CONTEXT_WORDS) {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if is_base58(bytes[start]) && left_boundary(line, start) {
            let end = ascii_run_end(bytes, start, is_base58);
            if (87..=88).contains(&(end - start)) && right_boundary(line, end) {
                let value = &line[start..end];
                if distinct_bytes(value) >= 20 && !is_placeholder(value) {
                    spans.push(Span { start, end });
                }
            }
            start = end.max(start + 1);
        } else {
            start += 1;
        }
    }
    sorted(spans)
}

/// Infura RPC: `…infura.io/v3/<32 hex>` (и `…/ws/v3/<32 hex>`) — ключ проекта.
fn find_infura_key(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for marker in ["infura.io/v3/", "infura.io/ws/v3/"] {
        for (at, _) in line.match_indices(marker) {
            let key_start = at + marker.len();
            let end = key_start + 32;
            let Some(body) = bytes.get(key_start..end) else {
                continue;
            };
            if body.iter().copied().all(is_ascii_hex)
                && right_boundary_for(line, end, is_ascii_hex)
                && !is_placeholder(&line[key_start..end])
            {
                spans.push(Span {
                    start: key_start,
                    end,
                });
            }
        }
    }
    sorted(spans)
}

/// Alchemy: ключ в RPC-URL `…g.alchemy.com/v2/<key>` и API-ключ `alch_`/`alcht_`.
fn find_alchemy_key(line: &str) -> Vec<Span> {
    const MARKER: &str = "g.alchemy.com/v2/";
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for (at, _) in line.match_indices(MARKER) {
        let key_start = at + MARKER.len();
        let end = ascii_run_end(bytes, key_start, is_urlsafe);
        let key = &line[key_start..end];
        if (20..=64).contains(&key.len())
            && distinct_bytes(key) >= 10
            && right_boundary_for(line, end, is_urlsafe)
            && !is_placeholder(key)
        {
            spans.push(Span {
                start: key_start,
                end,
            });
        }
    }
    add_variable_prefixed(line, "alcht_", 20, 120, is_urlsafe, &mut spans);
    add_variable_prefixed(line, "alch_", 20, 120, is_urlsafe, &mut spans);
    sorted(spans)
}

/// base58-декод (big-endian). Маленькие входы (≤112 символов), поэтому `insert(0, …)` ок.
fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out: Vec<u8> = Vec::new();
    for ch in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == ch)? as u32;
        for byte in out.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    for ch in s.bytes() {
        if ch == b'1' {
            out.insert(0, 0);
        } else {
            break;
        }
    }
    Some(out)
}

/// base58check: декодирует и проверяет 4-байтовую контрольную сумму (двойной SHA-256),
/// возвращает полезную нагрузку (версия + данные) без контрольной суммы.
fn base58check_payload(s: &str) -> Option<Vec<u8>> {
    let data = base58_decode(s)?;
    if data.len() < 5 {
        return None;
    }
    let (payload, checksum) = data.split_at(data.len() - 4);
    let once = hash::sha256(payload);
    let twice = hash::sha256(&once);
    (twice[..4] == *checksum).then(|| payload.to_vec())
}

/// Bitcoin WIF: base58check, версия 0x80. `5` + 51 символ (несжатый) или `K`/`L` + 52
/// (сжатый). Самопроверяемый контрольной суммой — near-zero FP.
fn find_bitcoin_wif(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if matches!(bytes[start], b'5' | b'K' | b'L') && left_boundary(line, start) {
            let end = ascii_run_end(bytes, start, is_base58);
            let len = end - start;
            let plausible = (bytes[start] == b'5' && len == 51)
                || (matches!(bytes[start], b'K' | b'L') && len == 52);
            if plausible
                && right_boundary(line, end)
                && let Some(payload) = base58check_payload(&line[start..end])
                && payload.first() == Some(&0x80)
                && matches!(payload.len(), 33 | 34)
            {
                spans.push(Span { start, end });
            }
            start = end.max(start + 1);
        } else {
            start += 1;
        }
    }
    sorted(spans)
}

/// HD-кошелёк master key `xprv…`: base58check (111 символов), версия 0x0488ADE4.
fn find_hd_master_key(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for (start, _) in line.match_indices("xprv") {
        if !left_boundary(line, start) {
            continue;
        }
        let end = ascii_run_end(bytes, start, is_base58);
        if end - start == 111
            && right_boundary(line, end)
            && let Some(payload) = base58check_payload(&line[start..end])
            && payload.len() >= 4
            && payload[..4] == [0x04, 0x88, 0xAD, 0xE4]
        {
            spans.push(Span { start, end });
        }
    }
    sorted(spans)
}

fn find_discord_bot_token(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();

    for start in 0..bytes.len() {
        if !matches!(bytes[start], b'M' | b'N' | b'O') || !left_boundary(line, start) {
            continue;
        }
        let first_end = ascii_run_end(bytes, start, is_urlsafe);
        // Первая часть — base64 от числового id (17+ цифр → 23+ символа). Проверка
        // декодированием отсекает идентификаторы вида `LongName.method.otherName`.
        if !(23..=30).contains(&(first_end - start))
            || bytes.get(first_end) != Some(&b'.')
            || !is_base64_of_digits(&bytes[start..first_end])
        {
            continue;
        }
        let second_start = first_end + 1;
        let second_end = ascii_run_end(bytes, second_start, is_urlsafe);
        if second_end - second_start != 6 || bytes.get(second_end) != Some(&b'.') {
            continue;
        }
        let signature_start = second_end + 1;
        let end = ascii_run_end(bytes, signature_start, is_urlsafe);
        if !(27..=64).contains(&(end - signature_start))
            || !right_boundary_for(line, end, is_urlsafe)
            || is_placeholder(&line[signature_start..end])
        {
            continue;
        }
        spans.push(Span { start, end });
    }

    sorted(spans)
}

/// Shopify: `shpat_` (Admin API access token), `shpca_` (custom app),
/// `shppa_` (private app), `shpss_` (shared secret) — каждый + 32 hex
/// (gitleaks `shopify-access-token`, `shopify-custom-access-token`,
/// `shopify-private-app-access-token`, `shopify-shared-secret`).
fn find_shopify_access_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for prefix in ["shpat_", "shpca_", "shppa_", "shpss_"] {
        add_fixed_prefixed(line, prefix, 32, is_ascii_hex, &mut spans);
    }
    sorted(spans)
}

fn find_npm_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_fixed_prefixed(line, "npm_", 36, is_ascii_alphanumeric, &mut spans);
    spans
}

fn find_pypi_token(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    add_variable_prefixed(
        line,
        "pypi-AgEIcHlwaS5vcmc",
        16,
        1024,
        is_urlsafe,
        &mut spans,
    );
    spans
}

fn find_telegram_bot(line: &str) -> Vec<Span> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    for (colon, byte) in bytes.iter().enumerate() {
        if *byte != b':' {
            continue;
        }
        let mut start = colon;
        while start > 0 && bytes[start - 1].is_ascii_digit() {
            start -= 1;
        }
        let digits = colon - start;
        if !(8..=10).contains(&digits) || !left_boundary(line, start) {
            continue;
        }
        let end = colon + 1 + 35;
        let Some(body) = bytes.get(colon + 1..end) else {
            continue;
        };
        if !body.iter().copied().all(is_urlsafe) || !right_boundary_for(line, end, is_urlsafe) {
            continue;
        }
        let candidate = &line[start..end];
        if !is_placeholder(candidate) {
            spans.push(Span { start, end });
        }
    }
    sorted(spans)
}

fn find_private_key(line: &str) -> Vec<Span> {
    let begin = "-----BEGIN ";
    let marker = "PRIVATE KEY";
    let mut spans = Vec::new();
    let mut search_from = 0;
    while let Some(relative) = line[search_from..].find(begin) {
        let start = search_from + relative;
        let body_start = start + begin.len();
        let Some(marker_relative) = line[body_start..].find(marker) else {
            break;
        };
        let marker_start = body_start + marker_relative;
        // PEM: `PRIVATE KEY-----`; OpenPGP armor: `PRIVATE KEY BLOCK-----`.
        let after = &line[marker_start + marker.len()..];
        let ending_len = if after.starts_with("-----") {
            marker.len() + 5
        } else if after.starts_with(" BLOCK-----") {
            marker.len() + 11
        } else {
            search_from = body_start;
            continue;
        };
        let label = &line[body_start..marker_start];
        let valid_label = label.is_empty()
            || (label.ends_with(' ')
                && label.bytes().all(|byte| {
                    byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' '
                }));
        let end = marker_start + ending_len;
        if valid_label && left_boundary(line, start) && right_boundary(line, end) {
            spans.push(Span { start, end });
        }
        search_from = body_start;
    }
    sorted(spans)
}

fn find_url_credentials(line: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for (separator, _) in line.match_indices("://") {
        let bytes = line.as_bytes();
        let mut scheme_start = separator;
        while scheme_start > 0 && is_scheme_character(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        let scheme = &line[scheme_start..separator];
        if scheme.is_empty()
            || !scheme.as_bytes()[0].is_ascii_alphabetic()
            || !left_boundary(line, scheme_start)
        {
            continue;
        }

        let authority_start = separator + 3;
        let authority_end = line[authority_start..]
            .char_indices()
            .find(|(_, c)| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>')
            })
            .map(|(offset, _)| authority_start + offset)
            .unwrap_or(line.len());
        let authority = &line[authority_start..authority_end];
        let Some(at) = authority.rfind('@') else {
            continue;
        };
        if at + 1 == authority.len() {
            continue;
        }
        let userinfo = &authority[..at];
        let Some(colon) = userinfo.find(':') else {
            continue;
        };
        if colon == 0 || colon + 1 == userinfo.len() {
            continue;
        }
        let start = authority_start + colon + 1;
        let end = authority_start + at;
        if !is_placeholder(&line[start..end]) && !is_documentation_host(&authority[at + 1..]) {
            spans.push(Span { start, end });
        }
    }
    sorted(spans)
}

/// Хост, пароль к которому не может быть утечкой: зарезервированные под документацию
/// и тесты имена (RFC 2606, RFC 6761) и loopback. Это факт, а не эвристика:
/// `example.com` никому не принадлежит, `localhost` недоступен снаружи.
/// Имена сервисов docker-compose (`db`, `redis`) сюда НЕ входят — там пароли настоящие.
fn is_documentation_host(host_port: &str) -> bool {
    // Хвост из markdown/кода (`` host` ``, `host)`, `host,`) к имени хоста не относится.
    let cut = host_port
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')))
        .unwrap_or(host_port.len());
    let host_port = &host_port[..cut];
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest) // [::1]:8080
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // Шаблон вместо хоста (`${host}`) обрабатываем как обычный хост — пароль мог быть настоящим.
    matches!(
        host.as_str(),
        "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "host" | "hostname"
    ) || host.starts_with("127.")
        || ["example.com", "example.org", "example.net"]
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        || [".example", ".test", ".invalid", ".localhost"]
            .iter()
            .any(|tld| host.ends_with(tld))
}

fn add_fixed_prefixed(
    line: &str,
    prefix: &str,
    body_len: usize,
    allowed: fn(u8) -> bool,
    spans: &mut Vec<Span>,
) {
    let bytes = line.as_bytes();
    for (start, _) in line.match_indices(prefix) {
        if !left_boundary(line, start) {
            continue;
        }
        let end = start + prefix.len() + body_len;
        let Some(body) = bytes.get(start + prefix.len()..end) else {
            continue;
        };
        if body.iter().copied().all(allowed) && right_boundary_for(line, end, allowed) {
            let candidate = &line[start..end];
            if !is_placeholder(candidate) {
                spans.push(Span { start, end });
            }
        }
    }
}

fn add_variable_prefixed(
    line: &str,
    prefix: &str,
    min_body_len: usize,
    max_body_len: usize,
    allowed: fn(u8) -> bool,
    spans: &mut Vec<Span>,
) {
    let bytes = line.as_bytes();
    for (start, _) in line.match_indices(prefix) {
        if !left_boundary(line, start) {
            continue;
        }
        let body_start = start + prefix.len();
        let mut end = body_start;
        while end < bytes.len() && allowed(bytes[end]) {
            end += 1;
        }
        let body_len = end - body_start;
        if (min_body_len..=max_body_len).contains(&body_len) && right_boundary(line, end) {
            let candidate = &line[start..end];
            if !is_placeholder(candidate) {
                spans.push(Span { start, end });
            }
        }
    }
}

fn ascii_case_insensitive_positions(line: &str, needle: &str) -> Vec<usize> {
    let bytes = line.as_bytes();
    let needle = needle.as_bytes();
    if needle.len() > bytes.len() {
        return Vec::new();
    }
    (0..=bytes.len() - needle.len())
        .filter(|&start| bytes[start..start + needle.len()].eq_ignore_ascii_case(needle))
        .collect()
}

fn skip_ascii_whitespace(bytes: &[u8], cursor: &mut usize) {
    while bytes
        .get(*cursor)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        *cursor += 1;
    }
}

fn ascii_run_end(bytes: &[u8], start: usize, allowed: fn(u8) -> bool) -> usize {
    let mut end = start;
    while end < bytes.len() && allowed(bytes[end]) {
        end += 1;
    }
    end
}

fn left_boundary(line: &str, start: usize) -> bool {
    line[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !is_token_character(c))
}

fn right_boundary(line: &str, end: usize) -> bool {
    line.get(end..)
        .and_then(|rest| rest.chars().next())
        .is_none_or(|c| !is_token_character(c))
}

fn right_boundary_for(line: &str, end: usize, allowed: fn(u8) -> bool) -> bool {
    let Some(rest) = line.get(end..) else {
        return false;
    };
    match rest.as_bytes().first().copied() {
        None => true,
        Some(byte) if byte.is_ascii() => !allowed(byte) && !is_token_character(char::from(byte)),
        Some(_) => true,
    }
}

fn is_token_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

fn is_scheme_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn is_ascii_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_ascii_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn is_lower_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

/// Слово в строке без учёта регистра (`word` — в нижнем регистре).
fn mentions(line: &str, word: &str) -> bool {
    line.to_ascii_lowercase().contains(word)
}

/// base64/base64url без паддинга, который декодируется в 17+ ASCII-цифр.
fn is_base64_of_digits(segment: &[u8]) -> bool {
    let mut bits: u32 = 0;
    let mut nbits = 0;
    let mut digits = 0;
    for &b in segment {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return false,
        };
        bits = (bits << 6) | u32::from(v);
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            if !((bits >> nbits) as u8).is_ascii_digit() {
                return false;
            }
            bits &= (1 << nbits) - 1;
            digits += 1;
        }
    }
    digits >= 17
}

fn is_base58(byte: u8) -> bool {
    matches!(byte, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
}

fn has_lower_upper_digit(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_lowercase())
        && value.bytes().any(|byte| byte.is_ascii_uppercase())
        && value.bytes().any(|byte| byte.is_ascii_digit())
}

fn has_lower_and_upper(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_lowercase())
        && value.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn is_alphanumeric_or_underscore(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_upper_or_digit(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

fn is_urlsafe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_slack_character(byte: u8) -> bool {
    is_urlsafe(byte)
}

fn is_base64_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

fn sorted(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.start, span.end));
    spans.dedup();
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(rule_id: &str, line: &str) -> Vec<String> {
        let rule = all()
            .iter()
            .find(|rule| rule.info.id == rule_id)
            .expect("rule exists");
        assert_prefilter_agrees(line);
        (rule.find)(line)
            .into_iter()
            .map(|span| line[span.start..span.end].to_string())
            .collect()
    }

    fn assert_detected(rule_id: &str, line: &str, expected: &str) {
        assert_eq!(matches(rule_id, line), vec![expected.to_string()]);
    }

    fn assert_not_detected(rule_id: &str, line: &str) {
        assert!(
            matches(rule_id, line).is_empty(),
            "{rule_id} unexpectedly matched"
        );
    }

    #[test]
    fn rule_set_is_complete_and_stable() {
        let ids: Vec<&str> = all().iter().map(|rule| rule.info.id).collect();
        assert_eq!(
            ids,
            vec![
                "aws-access-key",
                "aws-secret-key",
                "github-token",
                "gitlab-token",
                "slack-token",
                "slack-webhook",
                "stripe-live",
                "google-api",
                "openai",
                "anthropic",
                "huggingface-token",
                "groq-api-key",
                "replicate-token",
                "perplexity-api-key",
                "xai-api-key",
                "resend-api-key",
                "sendgrid-api-key",
                "twilio-api-key",
                "mailgun-api-key",
                "discord-bot-token",
                "shopify-access-token",
                "npm-token",
                "pypi-token",
                "telegram-bot",
                "private-key",
                "url-credentials",
                "digitalocean-token",
                "supabase-secret",
                "evm-private-key",
                "evm-private-key-context",
                "crypto-seed-phrase",
                "crypto-test-mnemonic",
                "solana-keypair",
                "solana-private-key",
                "infura-key",
                "alchemy-key",
                "bitcoin-wif",
                "hd-master-key",
                "hardcoded-crypto-key",
                "fallback-secret",
                "hardcoded-password-check",
            ]
        );
    }

    #[test]
    fn supabase_secret_key_but_not_publishable() {
        let key = format!("{}{}", "sb_secret_", "N7x_Qp2-Lm".repeat(3) + "R");
        assert_detected(
            "supabase-secret",
            &format!("createClient(url, ~{key}~)").replace('~', "\""),
            &key,
        );
        assert_detected(
            "supabase-secret",
            &format!("SUPABASE_SECRET_KEY={key}"),
            &key,
        );
        // Ключ для браузера, короткое тело и заглушка — не находки.
        let publishable = format!("{}{}", "sb_publishable_", "N7x_Qp2-Lm".repeat(3) + "R");
        assert_not_detected("supabase-secret", &publishable);
        assert_not_detected("supabase-secret", &format!("{}{}", "sb_secret_", "short"));
        assert_not_detected(
            "supabase-secret",
            &format!("{}{}", "sb_secret_", "x".repeat(24)),
        );
    }

    #[test]
    fn aws_access_key_examples() {
        let first = format!("{}{}", "AKIA", "A1".repeat(8));
        let second = format!("{}{}", "ASIA", "Z9".repeat(8));
        assert_detected("aws-access-key", &format!("key={first}"), &first);
        assert_detected("aws-access-key", &format!("'{second}'"), &second);

        let example = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        assert_not_detected("aws-access-key", &example);
        assert_not_detected("aws-access-key", &format!("{}{}", "AKIA", "A".repeat(15)));
        assert_not_detected("aws-access-key", &format!("{}{}", "AKIA", "A".repeat(17)));
    }

    #[test]
    fn aws_secret_key_examples() {
        let first = "Ab1/".repeat(10);
        let second = "Z+9=".repeat(10);
        assert_detected(
            "aws-secret-key",
            &format!("aws_secret_access_key = '{first}'"),
            &first,
        );
        assert_detected(
            "aws-secret-key",
            &format!("\"AWS_SECRET_ACCESS_KEY\": \"{second}\""),
            &second,
        );

        assert_not_detected(
            "aws-secret-key",
            &format!("aws_secret_access_key={}", "A".repeat(39)),
        );
        assert_not_detected("aws-secret-key", &format!("unrelated={}", "A".repeat(40)));
        assert_not_detected(
            "aws-secret-key",
            &format!("aws_secret_access_key={}", "x".repeat(40)),
        );
    }

    #[test]
    fn aws_secret_key_off_format_lengths_for_s3_compatible_services() {
        // 38 characters (as in leaky-repo), 43 (DigitalOcean Spaces), 20 (minimum).
        for value in [
            ["nAH2Vz", "KrMrRjySLlt8HCdFU3tM2TUuUZgh39NX"].concat(),
            ["Qz7Kp2Lm9Xw4", "Rt6Yh3/Bn8Vc1+Df5Gs0Jk2Lp4Mn"].concat(),
            ["k9Lm2Qz7Xw", "4Rt6Yh3Bn8"].concat(),
        ] {
            assert_detected(
                "aws-secret-key",
                &format!("export AWS_SECRET_ACCESS_KEY={value} # prod"),
                &value,
            );
            assert_detected(
                "aws-secret-key",
                &format!("aws_secret_access_key = \"{value}\""),
                &value,
            );
        }
        for line in [
            // too short / too long
            format!(
                "aws_secret_access_key={}",
                ["k9Lm2Qz7Xw", "4Rt6Yh3Bn"].concat()
            ),
            format!("aws_secret_access_key={}", "Ab1".repeat(22)),
            // no digit / no upper case: words, not random
            format!("aws_secret_access_key={}", "getSecretAccessKeyFromVault"),
            format!("aws_secret_access_key={}", "k9lm2qz7xw4rt6yh3bn8v"),
            // placeholder words
            format!("aws_secret_access_key={}", "YourSecretAccessKey123Here"),
            format!("AWS_SECRET_ACCESS_KEY={}", "Example0Key0For0Docs0Only"),
            format!("AWS_SECRET_ACCESS_KEY={}", "Minio123Test456Local789"),
            // code and references
            "client(aws_secret_access_key=aws_secret_key_2024, region=r)".to_string(),
            "aws_secret_access_key=os.environ['AWS_SECRET_ACCESS_KEY']".to_string(),
            "aws_secret_access_key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}".to_string(),
            "aws_secret_access_key = var.Secret2Key3Value4Long".to_string(),
            // unterminated quote / run glued to other text
            format!(
                "aws_secret_access_key=\"{}",
                ["k9Lm2Qz7Xw", "4Rt6Yh3Bn8"].concat()
            ),
            format!(
                "aws_secret_access_key={}-x",
                ["k9Lm2Qz7Xw", "4Rt6Yh3Bn8"].concat()
            ),
        ] {
            assert_not_detected("aws-secret-key", &line);
        }
    }

    #[test]
    fn github_token_examples() {
        let classic = format!("{}{}", "ghp_", "A1".repeat(18));
        let fine_grained = format!("{}{}", "github_pat_", "Ab_".repeat(27) + "Z");
        assert_detected("github-token", &classic, &classic);
        assert_detected(
            "github-token",
            &format!("token={fine_grained}"),
            &fine_grained,
        );

        assert_not_detected("github-token", &format!("{}{}", "gho_", "A".repeat(35)));
        assert_not_detected("github-token", &format!("{}{}", "ghu_", "A".repeat(37)));
        assert_not_detected("github-token", &format!("{}{}", "ghp_", "x".repeat(36)));
    }

    #[test]
    fn gitlab_token_examples() {
        let first = format!("{}{}", "glpat-", "A1".repeat(10));
        let second = format!("{}{}", "glpat-", "z9".repeat(10));
        assert_detected("gitlab-token", &first, &first);
        assert_detected("gitlab-token", &format!("token: {second}"), &second);

        assert_not_detected("gitlab-token", &format!("{}{}", "glpat-", "A".repeat(19)));
        assert_not_detected("gitlab-token", &format!("{}{}", "glpat-", "A".repeat(256)));
        // Новый формат GitLab длиннее 20 — не должен теряться.
        let long = format!("{}{}", "glpat-", "Q7_k".repeat(10));
        assert_detected("gitlab-token", &long, &long);
        assert_not_detected("gitlab-token", &format!("{}{}", "glpat-", "x".repeat(20)));
    }

    #[test]
    fn slack_token_examples() {
        let first = format!("{}{}", "xoxb-", "1".repeat(20));
        let second = format!("{}{}-{}", "xoxp-", "2".repeat(10), "Ab".repeat(10));
        let app = format!("{}1-{}-{}", "xapp-", "A7".repeat(8), "b9".repeat(8));
        assert_detected("slack-token", &first, &first);
        assert_detected("slack-token", &format!("slack={second}"), &second);
        assert_detected("slack-token", &format!("app={app}"), &app);

        assert_not_detected("slack-token", &format!("{}{}", "xoxa-", "A".repeat(19)));
        assert_not_detected("slack-token", &format!("{}{}", "xoxr-", "A".repeat(256)));
        assert_not_detected("slack-token", &format!("{}{}", "xoxs-", "x".repeat(20)));
        assert_not_detected("slack-token", &format!("{}{}", "xapp-", "x".repeat(20)));
    }

    #[test]
    fn slack_webhook_examples() {
        let team = format!("{}{}", "T", "19AZ".repeat(2));
        let service = format!("{}{}", "B", "28BY".repeat(2));
        let secret = "Ab9_".repeat(6);
        let webhook = format!(
            "{}{}{}{}{}{}",
            "https://hooks.slack.com/services/", team, "/", service, "/", secret
        );
        assert_detected("slack-webhook", &format!("hook=\"{webhook}\""), &webhook);

        let placeholder_secret = "X".repeat(24);
        let documented_placeholder = format!(
            "{}{}{}{}{}{}",
            "https://hooks.slack.com/services/",
            "T00000000",
            "/",
            "B00000000",
            "/",
            placeholder_secret
        );
        assert_not_detected("slack-webhook", &documented_placeholder);
        assert_not_detected("slack-webhook", &format!("{}/extra", webhook));
        assert_not_detected(
            "slack-webhook",
            &format!(
                "{}{}{}{}{}{}",
                "https://example.test/services/", team, "/", service, "/", secret
            ),
        );
    }

    #[test]
    fn stripe_live_examples() {
        let secret = format!("{}{}", "sk_live_", "A1".repeat(12));
        let restricted = format!("{}{}", "rk_live_", "z9".repeat(16));
        assert_detected("stripe-live", &secret, &secret);
        assert_detected("stripe-live", &format!("stripe={restricted}"), &restricted);

        assert_not_detected("stripe-live", &format!("{}{}", "sk_live_", "A".repeat(23)));
        assert_not_detected("stripe-live", &format!("{}{}", "rk_live_", "A".repeat(256)));
        assert_not_detected("stripe-live", &format!("{}{}", "sk_live_", "x".repeat(24)));
    }

    #[test]
    fn google_api_examples() {
        let first = format!("{}{}", "AIza", "A1_2-".repeat(7));
        let second = format!("{}{}", "AIza", "z9".repeat(17) + "Q");
        assert_detected("google-api", &first, &first);
        assert_detected("google-api", &format!("google={second}"), &second);

        assert_not_detected("google-api", &format!("{}{}", "AIza", "A".repeat(34)));
        assert_not_detected("google-api", &format!("{}{}", "AIza", "A".repeat(36)));
        assert_not_detected("google-api", &format!("{}{}", "AIza", "x".repeat(35)));
    }

    #[test]
    fn openai_examples() {
        let classic = format!("{}{}", "sk-", "A1".repeat(24));
        let project = format!("{}{}", "sk-proj-", "Ab_9-".repeat(4));
        assert_detected("openai", &classic, &classic);
        assert_detected("openai", &format!("openai={project}"), &project);

        assert_not_detected("openai", &format!("{}{}", "sk-", "A".repeat(47)));
        assert_not_detected("openai", &format!("{}{}", "sk-proj-", "A".repeat(19)));
        assert_not_detected("openai", &format!("{}{}", "sk-proj-", "x".repeat(20)));
    }

    #[test]
    fn anthropic_examples() {
        let first = format!("{}{}", "sk-ant-", "A1".repeat(10));
        let second = format!("{}{}", "sk-ant-", "api03_".repeat(5));
        assert_detected("anthropic", &first, &first);
        assert_detected("anthropic", &format!("anthropic={second}"), &second);

        assert_not_detected("anthropic", &format!("{}{}", "sk-ant-", "A".repeat(19)));
        assert_not_detected("anthropic", &format!("{}{}", "sk-ant-", "A".repeat(513)));
        assert_not_detected("anthropic", &format!("{}{}", "sk-ant-", "x".repeat(20)));
    }

    #[test]
    fn resend_api_key_examples() {
        let current = format!("{}{}_{}", "re_", "4Gk7mP2Q", "aB3dE5fG7hJ9kM2nP4qR6sT8");
        let legacy = format!("{}{}", "re_", "Tq7Lm2Xw9Zk4Bn8Pc5");
        assert_detected("resend-api-key", &current, &current);
        assert_detected("resend-api-key", &format!("RESEND_KEY={legacy}"), &legacy);
        // Без контекста legacy-форма — это идентификаторы.
        assert_not_detected("resend-api-key", &format!("key={legacy}"));
        // Склеиваем в рантайме: в строке исходника есть id правила — это контекст.
        for ident in [
            "IPv4Address6Pattern = re.compile(x)",
            "HTTPServer2ConfigLoader = 1",
        ] {
            assert_not_detected("resend-api-key", &format!("{}{ident}", "re_"));
        }

        assert_not_detected(
            "resend-api-key",
            &format!("{}{}_{}", "re_", "4Gk7mP2", "aB3dE5fG7hJ9kM2nP4qR6sT8"),
        );
        assert_not_detected(
            "resend-api-key",
            &format!("{}{}", "re_", "lowercaseonlyvalue123"),
        );
        assert_not_detected("resend-api-key", &format!("{}{}", "re_", "x".repeat(32)));
    }

    #[test]
    fn sendgrid_api_key_examples() {
        let first_tail = format!("{}Z", "b9_".repeat(14));
        let first = format!("{}{}.{}", "SG.", "A1".repeat(11), first_tail);
        let second_tail = format!("{}Y", "M2-".repeat(14));
        let second = format!("{}{}.{}", "SG.", "q7".repeat(11), second_tail);
        assert_detected("sendgrid-api-key", &first, &first);
        assert_detected("sendgrid-api-key", &format!("token='{second}'"), &second);

        assert_not_detected(
            "sendgrid-api-key",
            &format!("{}{}.{}", "SG.", "A".repeat(21), "B".repeat(43)),
        );
        assert_not_detected(
            "sendgrid-api-key",
            &format!("{}{}.{}", "SG.", "A".repeat(22), "B".repeat(42)),
        );
        assert_not_detected(
            "sendgrid-api-key",
            &format!("{}{}.{}", "SG.", "X".repeat(22), "X".repeat(43)),
        );
    }

    #[test]
    fn twilio_api_key_examples() {
        let first = format!("{}{}", "SK", "a1".repeat(16));
        let second = format!("{}{}", "SK", "b9".repeat(16));
        assert_detected("twilio-api-key", &first, &first);
        assert_detected("twilio-api-key", &format!("sid={second}"), &second);
        assert_not_detected("twilio-api-key", &format!("{}{}", "SK", "B9".repeat(16)));

        assert_not_detected("twilio-api-key", &format!("{}{}", "SK", "a".repeat(31)));
        assert_not_detected("twilio-api-key", &format!("{}{}", "SK", "a".repeat(33)));
        assert_not_detected("twilio-api-key", &format!("{}{}G", "SK", "a".repeat(31)));
    }

    #[test]
    fn mailgun_api_key_examples() {
        let first = format!("{}{}", "key-", "a1".repeat(16));
        let second = format!("{}{}", "key-", "B9".repeat(16));
        assert_detected("mailgun-api-key", &format!("MAILGUN_KEY={first}"), &first);
        assert_detected("mailgun-api-key", &format!("mailgun={second}"), &second);
        assert_detected(
            "mailgun-api-key",
            &format!("curl -s --user api:{first}"),
            &first,
        );
        assert_detected(
            "mailgun-api-key",
            &format!("auth=(\"api\", \"{first}\")"),
            &first,
        );
        // md5 в ключе кэша — не Mailgun.
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        assert_not_detected("mailgun-api-key", &format!("cache = 'key-{md5}'"));
        assert_not_detected("mailgun-api-key", &format!("redis.set(\"key-{md5}\", v)"));

        assert_not_detected("mailgun-api-key", &format!("{}{}", "key-", "a".repeat(31)));
        assert_not_detected("mailgun-api-key", &format!("{}{}", "key-", "a".repeat(33)));
        assert_not_detected("mailgun-api-key", &format!("{}{}z", "key-", "a".repeat(31)));
    }

    #[test]
    fn digitalocean_token_formats_and_boundaries() {
        let body = "0123456789aBcDeF".repeat(4);
        for prefix in ["dop_v1_", "doo_v1_", "dor_v1_"] {
            let token = format!("{prefix}{body}");
            assert_detected("digitalocean-token", &format!("ключ='{token}'"), &token);
            for invalid in [
                format!("x{token}"),
                format!("_{token}"),
                format!("{token}f"),
                format!("{token}z"),
                format!("{token}_"),
                format!("{prefix}{}", &body[..63]),
                format!("{prefix}{}g", &body[..63]),
                format!("{prefix}{}я", &body[..63]),
            ] {
                assert_not_detected("digitalocean-token", &invalid);
            }
        }
        let first = format!("{}{}", "dop_v1_", body);
        let second = format!("{}{}", "dor_v1_", body);
        assert_eq!(
            matches("digitalocean-token", &format!("{first};{second}")),
            vec![first, second]
        );
    }

    #[test]
    fn discord_bot_token_examples() {
        // id — base64 от вымышленных чисел: 123456789012345678, 987654321098765432,
        // 17-значного 12345678901234567 (23 символа).
        let first_id = "MTIzNDU2Nzg5MDEyMzQ1Njc4";
        let first = format!("{}.{}.{}", first_id, "A1_b-2", "z9_".repeat(9));
        let second_id = "OTg3NjU0MzIxMDk4NzY1NDMy";
        let second = format!("{}.{}.{}", second_id, "q8-W_3", "K2m-".repeat(8));
        let short = format!(
            "{}.{}.{}",
            "MTIzNDU2Nzg5MDEyMzQ1Njc",
            "A1_b-2",
            "z9_".repeat(9)
        );
        assert_detected("discord-bot-token", &first, &first);
        assert_detected("discord-bot-token", &format!("Bot {second}"), &second);
        assert_detected("discord-bot-token", &short, &short);
        // Длинные идентификаторы через точку: первая часть не base64 от цифр.
        assert_not_detected(
            "discord-bot-token",
            "MyVeryLongComponentNameXY.method.someVeryLongIdentifierNameHereOk",
        );

        assert_not_detected(
            "discord-bot-token",
            &format!("{}.{}.{}", "M".repeat(23), "A".repeat(6), "B".repeat(27)),
        );
        assert_not_detected(
            "discord-bot-token",
            &format!("{}.{}.{}", "M".repeat(24), "A".repeat(5), "B".repeat(27)),
        );
        assert_not_detected(
            "discord-bot-token",
            &format!("{}.{}.{}", "M".repeat(24), "A".repeat(6), "X".repeat(27)),
        );
    }

    #[test]
    fn shopify_access_token_examples() {
        let first = format!("{}{}", "shpat_", "a1".repeat(16));
        let second = format!("{}{}", "shpat_", "B9".repeat(16));
        assert_detected("shopify-access-token", &first, &first);
        assert_detected("shopify-access-token", &format!("token={second}"), &second);

        assert_not_detected(
            "shopify-access-token",
            &format!("{}{}", "shpat_", "a".repeat(31)),
        );
        assert_not_detected(
            "shopify-access-token",
            &format!("{}{}", "shpat_", "a".repeat(33)),
        );
        assert_not_detected(
            "shopify-access-token",
            &format!("{}{}z", "shpat_", "a".repeat(31)),
        );
    }

    #[test]
    fn shopify_other_token_types_examples() {
        for prefix in ["shpss_", "shpca_", "shppa_"] {
            let token = format!("{prefix}{}", "c3".repeat(16));
            assert_detected("shopify-access-token", &token, &token);
            assert_detected(
                "shopify-access-token",
                &format!("SHOPIFY_SECRET=\"{token}\""),
                &token,
            );
            assert_not_detected(
                "shopify-access-token",
                &format!("{prefix}{}", "c".repeat(31)),
            );
            assert_not_detected(
                "shopify-access-token",
                &format!("{prefix}{}", "c".repeat(33)),
            );
            assert_not_detected(
                "shopify-access-token",
                &format!("{prefix}{}g", "c".repeat(31)),
            );
            assert_not_detected(
                "shopify-access-token",
                &format!("{prefix}{}", "x".repeat(32)),
            );
            assert_not_detected(
                "shopify-access-token",
                &format!("my{prefix}{}", "c3".repeat(16)),
            );
        }
        // Похожий, но не документированный префикс.
        assert_not_detected(
            "shopify-access-token",
            &format!("{}{}", "shpxx_", "c3".repeat(16)),
        );
    }

    #[test]
    fn huggingface_token_examples() {
        let first = format!("{}{}", "hf_", "AbCdEfGhQr".repeat(3) + "StUv");
        let second = format!("{}{}", "hf_", "Kz8mQ".repeat(6) + "Lw2p");
        assert_detected("huggingface-token", &first, &first);
        assert_detected("huggingface-token", &format!("token=\"{second}\""), &second);
        assert_detected(
            "huggingface-token",
            &format!("export HF_TOKEN={first}"),
            &first,
        );

        // Длина ровно 34.
        assert_not_detected(
            "huggingface-token",
            &format!("{}{}", "hf_", "Ab".repeat(16) + "C"),
        );
        assert_not_detected(
            "huggingface-token",
            &format!("{}{}", "hf_", "Ab".repeat(17) + "C"),
        );
        // Алфавит: `-`/`_` внутри — это уже не токен.
        assert_not_detected(
            "huggingface-token",
            &format!("{}{}", "hf_", "Ab-".repeat(11) + "C"),
        );
        // Заглушки.
        assert_not_detected("huggingface-token", &format!("{}{}", "hf_", "x".repeat(34)));
        assert_not_detected("huggingface-token", &format!("{}{}", "hf_", "X".repeat(34)));
        assert_not_detected(
            "huggingface-token",
            &format!("{}{}", "hf_", "your_token_here"),
        );
        // Слитный идентификатор в одном регистре.
        assert_not_detected(
            "huggingface-token",
            &format!("{}{}", "hf_", "abcdefghij".repeat(3) + "klmn"),
        );
        // Границы слова.
        assert_not_detected("huggingface-token", &format!("my{first}"));
        assert_not_detected("huggingface-token", &format!("_{first}"));
        assert_not_detected("huggingface-token", &format!("{first}_suffix"));
    }

    #[test]
    fn groq_api_key_examples() {
        let first = format!("{}{}", "gsk_", "Ab3".repeat(17) + "Z");
        let second = format!("{}{}", "gsk_", "q9W".repeat(17) + "e");
        assert_detected("groq-api-key", &first, &first);
        assert_detected("groq-api-key", &format!("GROQ_API_KEY='{second}'"), &second);

        assert_not_detected("groq-api-key", &format!("{}{}", "gsk_", "Ab3".repeat(17)));
        assert_not_detected(
            "groq-api-key",
            &format!("{}{}", "gsk_", "Ab3".repeat(17) + "ZZ"),
        );
        assert_not_detected(
            "groq-api-key",
            &format!("{}{}", "gsk_", "Ab_".repeat(17) + "Z"),
        );
        assert_not_detected("groq-api-key", &format!("{}{}", "gsk_", "x".repeat(52)));
        assert_not_detected("groq-api-key", &format!("{}{}", "gsk_", "your_key_here"));
        assert_not_detected("groq-api-key", &format!("ab{first}"));
        assert_not_detected("groq-api-key", &format!("{first}-x"));
    }

    #[test]
    fn replicate_token_examples() {
        let first = format!("{}{}", "r8_", "Ab3".repeat(12) + "Z");
        let second = format!("{}{}", "r8_", "Kq_7-".repeat(7) + "Lw");
        assert_detected("replicate-token", &first, &first);
        assert_detected(
            "replicate-token",
            &format!("REPLICATE_API_TOKEN={second}"),
            &second,
        );
        assert_detected(
            "replicate-token",
            &format!("Authorization: Bearer {first}"),
            &first,
        );

        assert_not_detected("replicate-token", &format!("{}{}", "r8_", "Ab3".repeat(12)));
        assert_not_detected(
            "replicate-token",
            &format!("{}{}", "r8_", "Ab3".repeat(12) + "ZZ"),
        );
        assert_not_detected(
            "replicate-token",
            &format!("{}{}", "r8_", "Ab.".repeat(12) + "Z"),
        );
        assert_not_detected("replicate-token", &format!("{}{}", "r8_", "x".repeat(37)));
        // snake_case-переменная ровно в 37 символов после префикса.
        assert_not_detected(
            "replicate-token",
            &format!("{}{}", "r8_", "register_value_for_cpu_context_saved1"),
        );
        assert_not_detected("replicate-token", &format!("cr{first}"));
        assert_not_detected("replicate-token", &format!("x{first}"));
    }

    #[test]
    fn perplexity_api_key_examples() {
        let first = format!("{}{}", "pplx-", "Ab3".repeat(16));
        let second = format!("{}{}", "pplx-", "9qW".repeat(16));
        assert_detected("perplexity-api-key", &first, &first);
        assert_detected(
            "perplexity-api-key",
            &format!("PERPLEXITY_API_KEY: \"{second}\""),
            &second,
        );

        assert_not_detected(
            "perplexity-api-key",
            &format!("{}{}", "pplx-", "Ab3".repeat(15) + "Ab"),
        );
        assert_not_detected(
            "perplexity-api-key",
            &format!("{}{}", "pplx-", "Ab3".repeat(16) + "Z"),
        );
        assert_not_detected(
            "perplexity-api-key",
            &format!("{}{}", "pplx-", "Ab_".repeat(16)),
        );
        assert_not_detected(
            "perplexity-api-key",
            &format!("{}{}", "pplx-", "x".repeat(48)),
        );
        assert_not_detected(
            "perplexity-api-key",
            &format!("{}{}", "pplx-", "your-api-key"),
        );
        assert_not_detected("perplexity-api-key", &format!("a{first}"));
    }

    #[test]
    fn xai_api_key_examples() {
        let first = format!("{}{}", "xai-", "Ab3_".repeat(20));
        let second = format!("{}{}", "xai-", "Zq81".repeat(20));
        assert_detected("xai-api-key", &first, &first);
        assert_detected("xai-api-key", &format!("XAI_API_KEY={second}"), &second);

        assert_not_detected("xai-api-key", &format!("{}{}", "xai-", "Ab3_".repeat(19)));
        assert_not_detected(
            "xai-api-key",
            &format!("{}{}", "xai-", "Ab3_".repeat(20) + "Q"),
        );
        assert_not_detected("xai-api-key", &format!("{}{}", "xai-", "Ab3-".repeat(20)));
        assert_not_detected("xai-api-key", &format!("{}{}", "xai-", "x".repeat(80)));
        // CSS-класс и BEM-имя — не ключ.
        assert_not_detected(
            "xai-api-key",
            "<div class=\"xai-button xai-button--primary\">",
        );
        assert_not_detected("xai-api-key", &format!("ab{first}"));
    }

    #[test]
    fn ai_key_fp_probes_are_not_findings() {
        // Строки, похожие на реальный код с этими префиксами.
        let probes = [
            "from huggingface_hub import hf_hub_download",
            "hf_token = os.environ[\"HF_TOKEN\"]",
            "hf_api = HfApi(token=hf_token)",
            "def hf_download_and_cache_model_weights_from_hub(repo):",
            "r8_value = cpu.regs.r8_",
            "mov r8_saved, r8",
            "let r8_register_value_for_cpu_context_save = 0;",
            ".xai-sidebar-collapsed { display: none; }",
            "<span class=\"xai-logo xai-logo--large\"></span>",
            "import { gsk_init } from './gsk_wrapper';",
            "pplx-online-model = \"pplx-70b-online\"",
            "shpat_token = env('SHOPIFY_ACCESS_TOKEN')",
        ];
        let ids = [
            "huggingface-token",
            "groq-api-key",
            "replicate-token",
            "perplexity-api-key",
            "xai-api-key",
            "shopify-access-token",
        ];
        for probe in probes {
            for id in ids {
                assert!(matches(id, probe).is_empty(), "{id} matched {probe}");
            }
        }
    }

    #[test]
    fn npm_token_examples() {
        let first = format!("{}{}", "npm_", "A1".repeat(18));
        let second = format!("{}{}", "npm_", "b9".repeat(18));
        assert_detected("npm-token", &first, &first);
        assert_detected("npm-token", &format!("token={second}"), &second);

        assert_not_detected("npm-token", &format!("{}{}", "npm_", "A".repeat(35)));
        assert_not_detected("npm-token", &format!("{}{}", "npm_", "A".repeat(37)));
        assert_not_detected("npm-token", &format!("{}{}", "npm_", "x".repeat(36)));
    }

    #[test]
    fn pypi_token_examples() {
        let prefix = "pypi-AgEIcHlwaS5vcmc";
        let first = format!("{prefix}{}", "A1".repeat(8));
        let second = format!("{prefix}{}", "b9_-".repeat(5));
        assert_detected("pypi-token", &first, &first);
        assert_detected("pypi-token", &format!("password={second}"), &second);

        assert_not_detected("pypi-token", &format!("{prefix}{}", "A".repeat(15)));
        assert_not_detected("pypi-token", &format!("{prefix}{}", "A".repeat(1025)));
        assert_not_detected("pypi-token", &format!("{prefix}{}", "x".repeat(16)));
    }

    #[test]
    fn telegram_bot_examples() {
        let first = format!("{}:{}", "12345678", "A1_-".repeat(8) + "AbC");
        let second = format!("{}:{}", "1234567890", "z9".repeat(17) + "Q");
        assert_detected("telegram-bot", &first, &first);
        assert_detected("telegram-bot", &format!("bot={second}"), &second);

        assert_not_detected("telegram-bot", &format!("{}:{}", "1234567", "A".repeat(35)));
        assert_not_detected(
            "telegram-bot",
            &format!("{}:{}", "12345678", "A".repeat(36)),
        );
        assert_not_detected(
            "telegram-bot",
            &format!("{}:{}", "12345678", "x".repeat(35)),
        );
    }

    #[test]
    fn private_key_examples() {
        let generic = format!("{}{}", "-----BEGIN ", "PRIVATE KEY-----");
        let rsa = format!("{}{}", "-----BEGIN RSA ", "PRIVATE KEY-----");
        assert_detected("private-key", &generic, &generic);
        assert_detected("private-key", &format!("header {rsa}"), &rsa);

        let public = format!("{}{}", "-----BEGIN ", "PUBLIC KEY-----");
        let placeholder = format!("{}{}", "-----BEGIN ", "<your-key> PRIVATE KEY-----");
        assert_not_detected("private-key", &public);
        assert_not_detected("private-key", &placeholder);
    }

    #[test]
    fn url_credential_examples() {
        let first = format!(
            "{}{}{}",
            "https://alice:", "s3cretValue", "@git.mycompany.io"
        );
        let second = format!("{}{}{}", "postgres://db_user:", "p%40ss", "@db:5432/db");
        assert_detected("url-credentials", &first, "s3cretValue");
        assert_detected("url-credentials", &second, "p%40ss");

        assert_not_detected("url-credentials", "https://alice@example.com");
        assert_not_detected("url-credentials", "https://alice:password@");
        let placeholder = format!("{}{}{}", "https://alice:", "changeme", "@example.com");
        assert_not_detected("url-credentials", &placeholder);
    }

    #[test]
    fn evm_private_key_0x_examples() {
        let hex = "0123456789abcdef".repeat(4);
        let key = format!("0x{hex}");
        assert_detected("evm-private-key", &format!("PRIVATE_KEY={key}"), &key);
        assert_detected("evm-private-key", &format!("signer = '{key}'"), &key);
        // Та же форма — tx hash / keccak / bytes32: вето по web3-шуму.
        assert_not_detected("evm-private-key", &format!("bytes32 root = {key};"));
        assert_not_detected("evm-private-key", &format!("const txHash = {key}"));
        assert_not_detected("evm-private-key", &format!("keccak256 output {key}"));
        // Низкоэнтропийные и неполные.
        assert_not_detected("evm-private-key", &format!("k=0x{}", "0".repeat(64)));
        assert_not_detected("evm-private-key", &format!("k=0x{}", "a".repeat(63)));
        assert_not_detected("evm-private-key", &format!("k=0x{}g", "a".repeat(63)));
    }

    #[test]
    fn evm_private_key_bare_hex_needs_context_and_entropy() {
        let hex = "0123456789abcdef".repeat(4);
        assert_detected(
            "evm-private-key-context",
            &format!("const walletKey = \"{hex}\""),
            &hex,
        );
        assert_detected(
            "evm-private-key-context",
            &format!("deployer private key {hex}"),
            &hex,
        );
        // Голый хеш без ключевого слова — не находка (это обычный tx hash / digest).
        assert_not_detected("evm-private-key-context", &format!("const h = \"{hex}\""));
        // Ключевое слово есть, но это keccak-выход — вето.
        assert_not_detected(
            "evm-private-key-context",
            &format!("wallet merkle root {hex}"),
        );
        // Контекст есть, но значение низкоэнтропийное.
        assert_not_detected(
            "evm-private-key-context",
            &format!("wallet private key {}", "a".repeat(64)),
        );
    }

    #[test]
    fn seed_phrase_valid_checksum_detected_test_mnemonic_is_info() {
        let valid = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        assert_detected(
            "crypto-seed-phrase",
            &format!("MNEMONIC=\"{valid}\""),
            valid,
        );
        assert_detected("crypto-seed-phrase", valid, valid);
        // Правильные слова, неверная контрольная сумма — не находка.
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert_not_detected("crypto-seed-phrase", bad);
        // Публичная тестовая мнемоника Hardhat: не настоящий кошелёк → только как info.
        let hardhat = "test test test test test test test test test test test junk";
        assert_not_detected("crypto-seed-phrase", hardhat);
        assert_detected("crypto-test-mnemonic", hardhat, hardhat);
        let all_zero = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_not_detected("crypto-seed-phrase", all_zero);
        assert_detected("crypto-test-mnemonic", all_zero, all_zero);
        // Не-слова из списка — не находка (обычная проза).
        assert_not_detected(
            "crypto-seed-phrase",
            "the quick brown fox jumps over the lazy dog again and then",
        );
    }

    #[test]
    fn mnemonic_checksum_covers_12_and_24_words() {
        // 24 слова: нулевая энтропия → последнее слово "art" (валидно), "abandon" — нет.
        let valid24: Vec<&str> = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art".split(' ').collect();
        assert!(mnemonic_checksum_ok(&valid24));
        let bad24: Vec<&str> = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon".split(' ').collect();
        assert!(!mnemonic_checksum_ok(&bad24));
        // "zoo"×11 + "wrong" — официальный вектор «все единицы», валиден.
        let ones: Vec<&str> = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
            .split(' ')
            .collect();
        assert!(mnemonic_checksum_ok(&ones));
    }

    #[test]
    fn solana_keypair_json_examples() {
        let nums: Vec<String> = (0..64).map(|i| ((i * 3 + 7) % 256).to_string()).collect();
        let array = format!("[{}]", nums.join(","));
        assert_detected("solana-keypair", &format!("const kp = {array};"), &array);
        // Ровно 64 числа 0..=255; 63/65 и значение вне диапазона — не находка.
        let short: Vec<String> = (0..63).map(|_| "1".to_string()).collect();
        assert_not_detected("solana-keypair", &format!("[{}]", short.join(",")));
        let long: Vec<String> = (0..65).map(|_| "1".to_string()).collect();
        assert_not_detected("solana-keypair", &format!("[{}]", long.join(",")));
        let over: Vec<String> = (0..64)
            .map(|i| if i == 0 { "256" } else { "1" }.to_string())
            .collect();
        assert_not_detected("solana-keypair", &format!("[{}]", over.join(",")));
    }

    #[test]
    fn solana_private_key_base58_examples() {
        let alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let key = format!("{alphabet}{}", &alphabet[..30]); // 88 base58 chars
        assert_detected(
            "solana-private-key",
            &format!("const SOLANA_SECRET_KEY = \"{key}\""),
            &key,
        );
        // Без контекста Solana — 88 base58 слишком общее, не находка.
        assert_not_detected("solana-private-key", &format!("const blob = \"{key}\""));
        // Слишком короткий.
        assert_not_detected(
            "solana-private-key",
            &format!("solana key {}", &alphabet[..50]),
        );
    }

    #[test]
    fn infura_and_alchemy_rpc_keys() {
        let project = "0123456789abcdef0123456789abcdef";
        assert_detected(
            "infura-key",
            &format!("https://mainnet.infura.io/v3/{project}"),
            project,
        );
        assert_detected(
            "infura-key",
            &format!("wss://mainnet.infura.io/ws/v3/{project}"),
            project,
        );
        assert_not_detected("infura-key", "https://mainnet.infura.io/v3/abc");

        let akey = "AbCdEf0123GhIjKl4567";
        assert_detected(
            "alchemy-key",
            &format!("https://eth-mainnet.g.alchemy.com/v2/{akey}"),
            akey,
        );
        let api = format!("{}{}", "alch_", "Ab3xK9mQ2wL7pR4tN8vZ");
        assert_detected("alchemy-key", &format!("ALCHEMY_API_KEY={api}"), &api);
        assert_not_detected("alchemy-key", "https://eth-mainnet.g.alchemy.com/v2/short");
    }

    #[test]
    fn bitcoin_wif_and_xprv_are_checksum_validated() {
        // Публичные примеры из Bitcoin Wiki / BIP-32 test vector 1.
        let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
        assert_detected("bitcoin-wif", &format!("priv = {wif}"), wif);
        // Испортим один символ — контрольная сумма не сходится.
        let bad_wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK";
        assert_not_detected("bitcoin-wif", &format!("priv = {bad_wif}"));

        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        assert_detected("hd-master-key", &format!("root = {xprv}"), xprv);
        let bad_xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHj";
        assert_not_detected("hd-master-key", &format!("root = {bad_xprv}"));
    }

    #[test]
    fn placeholder_examples_are_recognized() {
        assert!(is_placeholder(&format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")));
        assert!(is_placeholder("xxxx"));
        assert!(is_placeholder("<your-key>"));
        assert!(is_placeholder("changeme"));
        assert!(!is_placeholder("real-looking-value-A1b2"));
    }
}

#[cfg(test)]
mod review_tests {
    //! Регрессии с ревью T1.2 (Claude): реальные длины токенов и шаблоны.
    use super::*;

    fn found(rule_id: &str, line: &str) -> Vec<String> {
        let rule = all().iter().find(|r| r.info.id == rule_id).unwrap();
        assert_prefilter_agrees(line);
        (rule.find)(line)
            .into_iter()
            .map(|s| line[s.start..s.end].to_string())
            .collect()
    }

    #[test]
    fn realistic_long_tokens_are_not_lost_by_length_caps() {
        // Реальные ключи OpenAI sk-proj-* ~160+ символов, Anthropic ~100, PyPI ~180-300.
        let openai = format!("{}{}", "sk-proj-", "Ab3_x-Q9".repeat(21));
        let svc = format!("{}{}", "sk-svcacct-", "Zx81Kq_w".repeat(20));
        let anthropic = format!("{}{}", "sk-ant-api03-", "Kz8_Lw-2".repeat(12));
        let pypi = format!("{}{}", "pypi-AgEIcHlwaS5vcmc", "CJGQ2YzE4_-".repeat(30));
        let stripe = format!("{}{}", "sk_live_", "51HxQk2Lm".repeat(11));
        assert_eq!(found("openai", &openai), vec![openai.clone()]);
        assert_eq!(found("openai", &svc), vec![svc.clone()]);
        assert_eq!(found("anthropic", &anthropic), vec![anthropic.clone()]);
        assert_eq!(found("pypi-token", &pypi), vec![pypi.clone()]);
        assert_eq!(found("stripe-live", &stripe), vec![stripe.clone()]);
    }

    #[test]
    fn pgp_private_key_block_is_detected() {
        let pgp = format!("{}{}", "-----BEGIN PGP ", "PRIVATE KEY BLOCK-----");
        assert_eq!(found("private-key", &pgp), vec![pgp.clone()]);
        let public = format!("{}{}", "-----BEGIN PGP ", "PUBLIC KEY BLOCK-----");
        assert!(found("private-key", &public).is_empty());
    }

    #[test]
    fn url_credential_templates_are_not_findings() {
        for line in [
            "postgres://app:${DB_PASSWORD}@db:5432/app",
            "postgres://app:$DB_PASSWORD@db:5432/app",
            "redis://default:{{ .Values.pass }}@redis",
            "mysql://root:%MYSQL_PWD%@localhost",
            "amqp://guest:<password>@rabbit",
            "https://user:password@example.com",
            "https://user:****@example.com",
        ] {
            assert!(found("url-credentials", line).is_empty(), "{line}");
        }
        let real = format!("{}{}{}", "postgres://app:", "Tq9vL2mXw", "@db/app");
        assert_eq!(
            found("url-credentials", &real),
            vec!["Tq9vL2mXw".to_string()]
        );
    }
}

#[cfg(test)]
mod review_tests_fp {
    //! Ложные срабатывания, найденные прогоном по репозиторию jet (T1.6, Claude).
    use super::*;

    #[test]
    fn doc_placeholders_after_prefix_are_not_findings() {
        assert!(is_placeholder("ghp_xxx"));
        assert!(is_placeholder("ghp_secret"));
        assert!(is_placeholder("sk_live_token"));
        let url = all()
            .iter()
            .find(|r| r.info.id == "url-credentials")
            .unwrap();
        for line in [
            "https://user:ghp_xxx@github.com/org/repo.git",
            "https://user:ghp_secret@github.com/o/r.git",
            "https://u:p@host",
            "format!(\"https://u:{}@h\", pw)",
            "f\"https://u:{password}@h\"",
        ] {
            assert!((url.find)(line).is_empty(), "{line}");
        }
        // Настоящее значение после префикса — по-прежнему находка.
        assert!(!is_placeholder(&format!("{}{}", "ghp_", "Zq8".repeat(12))));
    }
}

#[cfg(test)]
mod review_tests_hosts {
    //! Ревью T1.6 (Claude): 17 из 23 находок корпуса — пароли к учебным хостам.
    use super::*;

    fn url(line: &str) -> Vec<String> {
        let r = all()
            .iter()
            .find(|r| r.info.id == "url-credentials")
            .unwrap();
        (r.find)(line)
            .into_iter()
            .map(|s| line[s.start..s.end].to_string())
            .collect()
    }

    #[test]
    fn documentation_and_loopback_hosts_are_not_leaks() {
        let pw = format!("{}{}", "Tq9v", "L2mXw");
        for host in [
            "localhost:8080",
            "127.0.0.1",
            "127.1.2.3:9",
            "[::1]:443",
            "host",
            "api.example.com",
            "example.org",
            "svc.test",
            "x.invalid",
            "app.localhost",
            "host`",
            "localhost)",
        ] {
            assert!(url(&format!("http://u:{pw}@{host}/p")).is_empty(), "{host}");
        }
    }

    #[test]
    fn real_and_internal_hosts_are_still_findings() {
        let pw = format!("{}{}", "Tq9v", "L2mXw");
        for host in [
            "db",
            "redis:6379",
            "prod.mycompany.com",
            "examples.com",
            "10.0.0.5",
        ] {
            assert_eq!(
                url(&format!("postgres://u:{pw}@{host}/x")),
                vec![pw.clone()],
                "{host}"
            );
        }
    }
}

#[cfg(test)]
mod prefilter_tests {
    //! P1 (T9.3): the literal prefilter never changes what the rules find.
    //! Values are the positive examples of the rule tests above, assembled at runtime.
    use super::*;

    /// At least one positive example per rule (from the rule tests).
    fn positives() -> Vec<(&'static str, String)> {
        let discord = format!(
            "{}.{}.{}",
            "MTIzNDU2Nzg5MDEyMzQ1Njc",
            "A1_b-2",
            "z9_".repeat(9)
        );
        let webhook = format!(
            "{}{}/{}/{}",
            "https://hooks.slack.com/services/",
            format_args!("{}{}", "T", "19AZ".repeat(2)),
            format_args!("{}{}", "B", "28BY".repeat(2)),
            "Ab9_".repeat(6)
        );
        let base58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let solana_key = format!("{base58_alphabet}{}", &base58_alphabet[..30]);
        let solana_keypair = {
            let nums: Vec<String> = (0..64).map(|i| ((i * 3 + 7) % 256).to_string()).collect();
            format!("[{}]", nums.join(","))
        };
        vec![
            (
                "aws-access-key",
                format!("key={}{}", "AKIA", "A1".repeat(8)),
            ),
            ("aws-access-key", format!("'{}{}'", "ASIA", "Z9".repeat(8))),
            (
                "aws-secret-key",
                format!("aws_secret_access_key = '{}'", "Ab1/".repeat(10)),
            ),
            (
                "aws-secret-key",
                format!("\"AWS_SECRET_ACCESS_KEY\": \"{}\"", "Z+9=".repeat(10)),
            ),
            (
                "aws-secret-key",
                format!(
                    "export Aws_Secret_Access_Key={}",
                    ["nAH2Vz", "KrMrRjySLlt8HCdFU3tM2TUuUZgh39NX"].concat()
                ),
            ),
            ("github-token", format!("{}{}", "ghp_", "A1".repeat(18))),
            (
                "github-token",
                format!("{}{}", "github_pat_", "Ab_".repeat(27) + "Z"),
            ),
            (
                "gitlab-token",
                format!("token: {}{}", "glpat-", "z9".repeat(10)),
            ),
            ("slack-token", format!("{}{}", "xoxb-", "1".repeat(20))),
            (
                "slack-token",
                format!("app={}1-{}-{}", "xapp-", "A7".repeat(8), "b9".repeat(8)),
            ),
            ("slack-webhook", format!("hook=\"{webhook}\"")),
            ("stripe-live", format!("{}{}", "sk_live_", "A1".repeat(12))),
            (
                "stripe-live",
                format!("stripe={}{}", "rk_live_", "z9".repeat(16)),
            ),
            ("google-api", format!("{}{}", "AIza", "A1_2-".repeat(7))),
            ("openai", format!("{}{}", "sk-", "A1".repeat(24))),
            (
                "openai",
                format!("openai={}{}", "sk-proj-", "Ab_9-".repeat(4)),
            ),
            ("anthropic", format!("{}{}", "sk-ant-", "A1".repeat(10))),
            (
                "huggingface-token",
                format!("{}{}", "hf_", "AbCdEfGhQr".repeat(3) + "StUv"),
            ),
            (
                "groq-api-key",
                format!("{}{}", "gsk_", "Ab3".repeat(17) + "Z"),
            ),
            (
                "replicate-token",
                format!("{}{}", "r8_", "Ab3".repeat(12) + "Z"),
            ),
            (
                "perplexity-api-key",
                format!("{}{}", "pplx-", "Ab3".repeat(16)),
            ),
            ("xai-api-key", format!("{}{}", "xai-", "Ab3_".repeat(20))),
            (
                "resend-api-key",
                format!("{}{}_{}", "re_", "4Gk7mP2Q", "aB3dE5fG7hJ9kM2nP4qR6sT8"),
            ),
            (
                "resend-api-key",
                format!("RESEND_KEY={}{}", "re_", "Tq7Lm2Xw9Zk4Bn8Pc5"),
            ),
            (
                "sendgrid-api-key",
                format!("{}{}.{}Z", "SG.", "A1".repeat(11), "b9_".repeat(14)),
            ),
            ("twilio-api-key", format!("sid={}{}", "SK", "b9".repeat(16))),
            (
                "mailgun-api-key",
                format!("curl -s --user api:{}{}", "key-", "a1".repeat(16)),
            ),
            ("discord-bot-token", discord.clone()),
            ("discord-bot-token", format!("Bot {discord}")),
            (
                "shopify-access-token",
                format!("{}{}", "shpat_", "a1".repeat(16)),
            ),
            (
                "shopify-access-token",
                format!("{}{}", "shpss_", "c3".repeat(16)),
            ),
            ("npm-token", format!("token={}{}", "npm_", "b9".repeat(18))),
            (
                "pypi-token",
                format!("{}{}", "pypi-AgEIcHlwaS5vcmc", "A1".repeat(8)),
            ),
            (
                "telegram-bot",
                format!("{}:{}", "12345678", "A1_-".repeat(8) + "AbC"),
            ),
            (
                "telegram-bot",
                format!("bot={}:{}", "1234567890", "z9".repeat(17) + "Q"),
            ),
            (
                "private-key",
                format!("header {}{}", "-----BEGIN RSA ", "PRIVATE KEY-----"),
            ),
            (
                "url-credentials",
                format!("{}{}{}", "postgres://db_user:", "p%40ss", "@db:5432/db"),
            ),
            (
                "digitalocean-token",
                format!("ключ='{}{}'", "dop_v1_", "0123456789aBcDeF".repeat(4)),
            ),
            (
                "supabase-secret",
                format!("SUPABASE_KEY={}{}", "sb_secret_", "aZ3_k9-Qw".repeat(4)),
            ),
            (
                "evm-private-key",
                format!("PRIVATE_KEY=0x{}", "0123456789abcdef".repeat(4)),
            ),
            (
                "evm-private-key-context",
                format!("wallet secret {}", "0123456789abcdef".repeat(4)),
            ),
            (
                "crypto-seed-phrase",
                "legal winner thank year wave sausage worth useful legal winner thank yellow"
                    .to_string(),
            ),
            (
                "crypto-test-mnemonic",
                "test test test test test test test test test test test junk".to_string(),
            ),
            ("solana-keypair", solana_keypair.clone()),
            (
                "solana-private-key",
                format!("const SOLANA_SECRET_KEY = \"{solana_key}\""),
            ),
            (
                "infura-key",
                format!(
                    "https://mainnet.infura.io/v3/{}",
                    "0123456789abcdef0123456789abcdef"
                ),
            ),
            (
                "alchemy-key",
                format!(
                    "https://eth-mainnet.g.alchemy.com/v2/{}",
                    "AbCdEf0123GhIjKl4567"
                ),
            ),
            (
                "bitcoin-wif",
                "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ".to_string(),
            ),
            (
                "hd-master-key",
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi".to_string(),
            ),
            (
                "hardcoded-crypto-key",
                "crypto.createHmac(~sha256~, ~k3y-for-tests~).update(d)".replace('~', "'"),
            ),
            (
                "fallback-secret",
                "const s = process.env.JWT_SECRET || ~secret~;".replace('~', "'"),
            ),
            (
                "fallback-secret",
                "KEY = os.getenv(~SECRET_KEY~, ~dev-only~)".replace('~', "'"),
            ),
            (
                "hardcoded-password-check",
                "if (password === ~letme1n~) {".replace('~', "'"),
            ),
        ]
    }

    #[test]
    fn every_rule_has_a_positive_example_and_the_prefilter_keeps_it() {
        let corpus = positives();
        for rule in all() {
            let examples: Vec<&String> = corpus
                .iter()
                .filter(|(id, _)| *id == rule.info.id)
                .map(|(_, line)| line)
                .collect();
            assert!(
                !examples.is_empty(),
                "no positive example for {}",
                rule.info.id
            );
            for line in examples {
                assert!(
                    !(rule.find)(line).is_empty(),
                    "{} does not match its example {line:?}",
                    rule.info.id
                );
                assert_prefilter_agrees(line);
            }
        }
    }

    #[test]
    fn prefilter_agrees_on_variations_of_every_example() {
        // Every prefix and suffix (covers the `min_len` edges: the shortest Discord token
        // is exactly 58 bytes, Telegram 44), plus context around the value, case flips and
        // several examples on one line.
        let corpus: Vec<String> = positives().into_iter().map(|(_, line)| line).collect();
        for line in &corpus {
            for i in (0..=line.len()).filter(|&i| line.is_char_boundary(i)) {
                assert_prefilter_agrees(&line[..i]);
                assert_prefilter_agrees(&line[i..]);
            }
            for variant in [
                format!("  x = \"{line}\" // ключ"),
                format!("ü{line}ü"),
                line.to_ascii_lowercase(),
                line.to_ascii_uppercase(),
                format!("{line} {line}"),
            ] {
                assert_prefilter_agrees(&variant);
            }
        }
        assert_prefilter_agrees(&corpus.join(" "));
        assert_prefilter_agrees("");
    }

    #[test]
    fn prefilter_agrees_on_generated_lines() {
        // Deterministic noise from trigger literals, halves of real examples and token
        // alphabets: lines that nearly match, match twice, or match across fragments.
        let mut fragments: Vec<String> = Vec::new();
        for triggers in triggers() {
            for literal in triggers.literals {
                fragments.push(literal.to_string());
                fragments.push(literal.to_ascii_uppercase());
            }
        }
        for (_, line) in positives() {
            let mid = (0..=line.len() / 2)
                .rev()
                .find(|&i| line.is_char_boundary(i))
                .unwrap_or(0);
            fragments.push(line[..mid].to_string());
            fragments.push(line[mid..].to_string());
        }
        for piece in [
            "A1",
            "z9_",
            "Ab3",
            "0123456789",
            "aBcDeF",
            "-",
            "_",
            ".",
            ":",
            "=",
            " ",
            "'",
            "\"",
            "/",
            "@",
            "MTIzNDU2Nzg5MDEyMzQ1Njc",
            "12345678",
            "ю",
        ] {
            fragments.push(piece.to_string());
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut matched = 0;
        for _ in 0..20_000 {
            let parts = 1 + (next() % 8) as usize;
            let line: String = (0..parts)
                .map(|_| fragments[(next() % fragments.len() as u64) as usize].as_str())
                .collect();
            assert_prefilter_agrees(&line);
            matched += usize::from(!super::super::scan_line(all(), 1, &line).is_empty());
        }
        // The generator must actually produce findings, or the test proves nothing. (Every
        // trigger literal is a fragment too, so more rules mean fewer complete examples per line.)
        assert!(matched > 600, "only {matched} generated lines had findings");
    }

    #[test]
    fn rules_without_literals_always_run() {
        // Fail open: no literals (or an empty one) means the rule runs on every line.
        let table = TriggerTable::new(&[
            Triggers::ALWAYS,
            Triggers::any(&["abc"]),
            Triggers::any(&[""]),
            Triggers {
                literals: &["Q"],
                ignore_case: true,
                min_len: 5,
            },
        ]);
        assert_eq!(table.candidates(""), 0b0101);
        assert_eq!(table.candidates("xabcx"), 0b0111);
        assert_eq!(table.candidates("ABC q"), 0b1101);
        assert_eq!(table.candidates("ABq"), 0b0101, "shorter than min_len");
        // The real table: one trigger entry per rule, in rule order.
        assert_eq!(triggers().len(), all().len());
    }
}
