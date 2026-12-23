//! Templates of the project and its places: checked as a whole before the first letter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use minijinja::value::ValueKind;
use minijinja::{Environment, Error, ErrorKind, HtmlEscape, UndefinedBehavior, Value};
use oxi_auth_core::AuthError;
use oxi_auth_core::mail::{
    Language, Mail, MailData, MailKind, MailKindSpec, MailRefusal, MailValue, MailVariable,
    MailVariableType,
};
use uuid::Uuid;

/// Largest source of one part. Mail programs cut a letter off at about 100 KB.
const MAX_SOURCE_BYTES: usize = 64 * 1024;
/// One unit pays for an instruction or 64 bytes of output, so this caps the time and the size.
const RENDER_FUEL: u64 = 5_000;
/// Name of the sender, available in every template.
const SENDER_NAME: &str = "sender_name";
/// Enough to reach every plural form of Kazakh, Russian and English.
const SAMPLE_NUMBERS: [i64; 6] = [0, 1, 2, 5, 11, 21];

/// Texts of one kind in one language, from the project or from one of its places.
#[derive(Debug, Clone)]
pub struct MailTemplate {
    /// `None` is the text of the project itself.
    pub place: Option<Uuid>,
    pub kind: MailKind,
    pub language: Language,
    pub subject: String,
    pub text: String,
    pub html: String,
}

impl MailTemplate {
    fn name(&self) -> String {
        template_name(self.place.as_ref(), &self.kind, &self.language)
    }
}

/// What every template of the project has to follow.
#[derive(Debug, Clone)]
pub struct TemplateRules {
    /// All languages of the project. A person whose language is not here gets the one their place
    /// has chosen, or the first one.
    pub languages: Vec<Language>,
    pub kinds: Vec<MailKindSpec>,
    /// Allow a code in the subject. It is then readable on a locked phone.
    pub secret_in_subject: bool,
}

impl TemplateRules {
    /// Check texts without starting anything, for example before an editor saves them.
    pub fn check(&self, template: &MailTemplate) -> Result<(), TemplateProblems> {
        let mut problems = self.problems();
        problems.extend(self.compile(template, &mut Engines::new()));
        TemplateProblems::or_ok(problems)
    }

    fn spec(&self, kind: &MailKind) -> Option<&MailKindSpec> {
        self.kinds.iter().find(|spec| spec.kind == *kind)
    }

    /// Mistakes in the rules themselves.
    fn problems(&self) -> Vec<TemplateProblem> {
        let mut problems = Vec::new();
        if self.languages.is_empty() {
            problems.push(TemplateProblem::whole("languages", "no language is listed"));
        }
        for spec in &self.kinds {
            let mut names = BTreeSet::from([SENDER_NAME]);
            for variable in &spec.variables {
                if !names.insert(&variable.name) {
                    problems.push(TemplateProblem::whole(
                        spec.kind.as_str(),
                        format!("variable `{}` is declared twice", variable.name),
                    ));
                }
            }
        }
        problems
    }

    /// Add a template to the engines and list everything that is wrong with it.
    fn compile(&self, template: &MailTemplate, engines: &mut Engines) -> Vec<TemplateProblem> {
        let name = template.name();
        let Some(spec) = self.spec(&template.kind) else {
            return vec![TemplateProblem::whole(name, "unknown kind of mail")];
        };
        if !self.languages.contains(&template.language) {
            return vec![TemplateProblem::whole(
                name,
                "the project does not list this language",
            )];
        }
        let parts = [
            (TemplatePart::Subject, &template.subject),
            (TemplatePart::Text, &template.text),
            (TemplatePart::Html, &template.html),
        ];
        let mut problems = Vec::new();
        for (part, source) in parts {
            let found = engines
                .add(&name, part, source)
                .and_then(|()| self.check_variables(spec, &name, part, engines))
                .and_then(|()| try_samples(spec, &name, part, engines));
            if let Err(problem) = found {
                problems.push(TemplateProblem {
                    template: name.clone(),
                    part: Some(part),
                    problem,
                });
            }
        }
        problems
    }

    /// Looks at every branch, including those the samples do not reach.
    fn check_variables(
        &self,
        spec: &MailKindSpec,
        name: &str,
        part: TemplatePart,
        engines: &Engines,
    ) -> Result<(), String> {
        let used = engines.variables(name, part)?;
        let known = |name: &str| {
            name == SENDER_NAME || spec.variables.iter().any(|variable| variable.name == name)
        };
        if let Some(unknown) = used.iter().find(|name| !known(name)) {
            return Err(format!("unknown variable `{unknown}`"));
        }
        for variable in spec.variables.iter().filter(|variable| variable.secret) {
            let is_used = used.contains(&variable.name);
            if part != TemplatePart::Subject && !is_used {
                return Err(format!("`{}` is missing", variable.name));
            }
            if part == TemplatePart::Subject && is_used && !self.secret_in_subject {
                return Err(format!(
                    "`{}` in the subject is visible on a locked screen",
                    variable.name
                ));
            }
        }
        Ok(())
    }
}

/// Checked templates of the project and all its places.
pub struct MailTemplates {
    engines: Engines,
    names: BTreeSet<String>,
    rules: TemplateRules,
    place_languages: BTreeMap<Uuid, Language>,
}

impl fmt::Debug for MailTemplates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailTemplates")
            .field("names", &self.names)
            .field("languages", &self.rules.languages)
            .field("place_languages", &self.place_languages)
            .finish_non_exhaustive()
    }
}

/// A letter ready to be put into an envelope.
pub(super) struct RenderedMail {
    pub language: Language,
    pub subject: String,
    pub text: String,
    pub html: String,
}

impl MailTemplates {
    /// The project must have every kind in every language. A place may replace any of them and
    /// choose the language for people whose own is unknown.
    pub fn new(
        rules: TemplateRules,
        place_languages: BTreeMap<Uuid, Language>,
        templates: &[MailTemplate],
    ) -> Result<Self, TemplateProblems> {
        let mut problems = rules.problems();
        for (place, language) in &place_languages {
            if !rules.languages.contains(language) {
                problems.push(TemplateProblem::whole(
                    place.to_string(),
                    format!("the project does not list the language `{language}`"),
                ));
            }
        }
        let mut engines = Engines::new();
        let mut names = BTreeSet::new();
        for template in templates {
            if names.insert(template.name()) {
                problems.extend(rules.compile(template, &mut engines));
            } else {
                problems.push(TemplateProblem::whole(template.name(), "is given twice"));
            }
        }
        for spec in &rules.kinds {
            for language in &rules.languages {
                let name = template_name(None, &spec.kind, language);
                if !names.contains(&name) {
                    problems.push(TemplateProblem::whole(name, "is missing"));
                }
            }
        }
        TemplateProblems::or_ok(problems)?;
        Ok(Self {
            engines,
            names,
            rules,
            place_languages,
        })
    }

    pub(super) fn render(
        &self,
        mail: &Mail,
        sender_name: &str,
    ) -> Result<RenderedMail, MailRefusal> {
        let spec = self.rules.spec(&mail.kind).ok_or(MailRefusal::Template)?;
        let values = values_of(spec, &mail.data, sender_name)?;
        let language = self.language_for(mail).ok_or(MailRefusal::Template)?;
        let name = mail
            .place
            .deepest_first()
            .map(|place| template_name(Some(place), &mail.kind, language))
            .find(|name| self.names.contains(name))
            .unwrap_or_else(|| template_name(None, &mail.kind, language));
        let render = |part| {
            self.engines
                .render(&name, part, &values)
                .map_err(|_| MailRefusal::Template)
        };
        let subject = render(TemplatePart::Subject)?;
        if !is_header_text(&subject) {
            return Err(MailRefusal::Subject);
        }
        Ok(RenderedMail {
            language: language.clone(),
            subject,
            text: render(TemplatePart::Text)?,
            html: render(TemplatePart::Html)?,
        })
    }

    /// The person's language, then the same without region, then the language of the deepest place
    /// that has set one, then the first language of the project. The project has every text in
    /// every language, so the choice never depends on which texts a place has replaced.
    fn language_for(&self, mail: &Mail) -> Option<&Language> {
        let listed = |wanted: &Language| self.rules.languages.iter().find(|have| *have == wanted);
        let own = mail
            .language
            .as_ref()
            .and_then(|language| listed(language).or_else(|| listed(&language.primary())));
        let of_place = || {
            mail.place
                .deepest_first()
                .find_map(|place| self.place_languages.get(place))
        };
        own.or_else(of_place)
            .or_else(|| self.rules.languages.first())
    }
}

/// One mistake, with the name of the template it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateProblem {
    /// `<place>/<kind>/<language>`, without the place for a text of the project.
    pub template: String,
    pub part: Option<TemplatePart>,
    pub problem: String,
}

impl TemplateProblem {
    pub(super) fn whole(template: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            template: template.into(),
            part: None,
            problem: problem.into(),
        }
    }
}

impl fmt::Display for TemplateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.template)?;
        if let Some(part) = self.part {
            write!(f, " ({})", part.as_str())?;
        }
        write!(f, ": {}", self.problem)
    }
}

/// Everything that is wrong, so that an author fixes it in one go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateProblems(pub Vec<TemplateProblem>);

impl TemplateProblems {
    pub(super) fn or_ok(problems: Vec<TemplateProblem>) -> Result<(), Self> {
        if problems.is_empty() {
            Ok(())
        } else {
            Err(Self(problems))
        }
    }
}

impl fmt::Display for TemplateProblems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mail templates are not usable")?;
        self.0.iter().try_for_each(|item| write!(f, "; {item}"))
    }
}

impl std::error::Error for TemplateProblems {}

impl From<TemplateProblems> for AuthError {
    fn from(problems: TemplateProblems) -> Self {
        Self::InvalidConfig(problems.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplatePart {
    Subject,
    Text,
    Html,
}

impl TemplatePart {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::Text => "text",
            Self::Html => "html",
        }
    }
}

/// HTML lives in an environment of its own, whose output is escaped whatever the template says.
struct Engines {
    plain: Environment<'static>,
    html: Environment<'static>,
}

impl Engines {
    fn new() -> Self {
        // An empty environment has no filters, functions or loader. `safe` is one of the filters.
        let mut plain = Environment::empty();
        plain.set_undefined_behavior(UndefinedBehavior::Strict);
        plain.set_fuel(Some(RENDER_FUEL));
        let mut html = plain.clone();
        plain.set_formatter(|out, _, value| {
            printable(value)?;
            write!(out, "{value}").map_err(Error::from)
        });
        html.set_formatter(|out, _, value| {
            printable(value)?;
            write!(out, "{}", HtmlEscape(&value.to_string())).map_err(Error::from)
        });
        Self { plain, html }
    }

    fn engine(&self, part: TemplatePart) -> &Environment<'static> {
        match part {
            TemplatePart::Subject | TemplatePart::Text => &self.plain,
            TemplatePart::Html => &self.html,
        }
    }

    fn add(&mut self, name: &str, part: TemplatePart, source: &str) -> Result<(), String> {
        let source = source.trim();
        if source.is_empty() {
            return Err("is empty".to_owned());
        }
        if source.len() > MAX_SOURCE_BYTES {
            return Err(format!("is larger than {MAX_SOURCE_BYTES} bytes"));
        }
        let engine = match part {
            TemplatePart::Subject | TemplatePart::Text => &mut self.plain,
            TemplatePart::Html => &mut self.html,
        };
        engine
            .add_template_owned(full_name(name, part), source.to_owned())
            .map_err(|err| err.to_string())
    }

    /// Dotted names stay whole, so `code.length` counts as an unknown variable.
    fn variables(&self, name: &str, part: TemplatePart) -> Result<BTreeSet<String>, String> {
        let template = self
            .engine(part)
            .get_template(&full_name(name, part))
            .map_err(|err| err.to_string())?;
        Ok(template.undeclared_variables(true).into_iter().collect())
    }

    fn render(
        &self,
        name: &str,
        part: TemplatePart,
        values: &BTreeMap<String, Value>,
    ) -> Result<String, Error> {
        self.engine(part)
            .get_template(&full_name(name, part))?
            .render(Value::from(values.clone()))
    }
}

/// Only text and numbers are printed. A missing optional value is an error, not the word "none".
fn printable(value: &Value) -> Result<(), Error> {
    match value.kind() {
        ValueKind::String | ValueKind::Number => Ok(()),
        kind => Err(Error::new(
            ErrorKind::InvalidOperation,
            format!("cannot print a value of type {kind}, check that it is given"),
        )),
    }
}

fn template_name(place: Option<&Uuid>, kind: &MailKind, language: &Language) -> String {
    match place {
        Some(place) => format!("{place}/{kind}/{language}"),
        None => format!("{kind}/{language}"),
    }
}

fn full_name(name: &str, part: TemplatePart) -> String {
    format!("{name}.{}", part.as_str())
}

/// Unicode bidirectional control characters can visually spoof subjects, names, and links.
pub(super) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// A line break in a header starts another header, and Bidi controls can spoof display text.
pub(super) fn is_header_text(text: &str) -> bool {
    !text.trim().is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_bidi_control(c))
}

fn values_of(
    spec: &MailKindSpec,
    data: &MailData,
    sender_name: &str,
) -> Result<BTreeMap<String, Value>, MailRefusal> {
    let known = |name| spec.variables.iter().any(|variable| variable.name == name);
    if data.iter().any(|(name, _)| !known(name)) {
        return Err(MailRefusal::Data);
    }
    let mut values = BTreeMap::from([(SENDER_NAME.to_owned(), Value::from(sender_name))]);
    for variable in &spec.variables {
        let value = match data.get(&variable.name) {
            None if variable.optional => Value::from(()),
            Some(value) if variable.accepts(value) => match value {
                MailValue::Text(text) => Value::from(text.expose_secret()),
                MailValue::Number(number) => Value::from(*number),
            },
            _ => return Err(MailRefusal::Data),
        };
        values.insert(variable.name.clone(), value);
    }
    Ok(values)
}

/// Render the part on data that covers plural forms, listed words, and missing optional values.
fn try_samples(
    spec: &MailKindSpec,
    name: &str,
    part: TemplatePart,
    engines: &Engines,
) -> Result<(), String> {
    let optional = || spec.variables.iter().filter(|variable| variable.optional);
    let mut presence: Vec<Vec<&str>> = vec![
        Vec::new(),
        optional().map(|variable| variable.name.as_str()).collect(),
    ];
    presence.extend(optional().map(|variable| vec![variable.name.as_str()]));
    let words = spec
        .variables
        .iter()
        .map(|variable| match &variable.value {
            MailVariableType::Choice(words) => words.len(),
            MailVariableType::Text | MailVariableType::Number | MailVariableType::Url => 1,
        })
        .max()
        .unwrap_or(1);
    for present in &presence {
        for number in SAMPLE_NUMBERS {
            for word in 0..words {
                let mut values = BTreeMap::from([(SENDER_NAME.to_owned(), Value::from("A & B"))]);
                values.extend(spec.variables.iter().map(|variable| {
                    let given = !variable.optional || present.contains(&variable.name.as_str());
                    let value = if given {
                        sample(variable, number, word)
                    } else {
                        Value::from(())
                    };
                    (variable.name.clone(), value)
                }));
                let output = engines
                    .render(name, part, &values)
                    .map_err(|err| err.to_string())?;
                if part == TemplatePart::Subject && !is_header_text(&output) {
                    return Err("must be a single line of text".to_owned());
                }
            }
        }
    }
    Ok(())
}

fn sample(variable: &MailVariable, number: i64, word: usize) -> Value {
    match &variable.value {
        MailVariableType::Text => Value::from("sample"),
        MailVariableType::Number => Value::from(number),
        MailVariableType::Url => Value::from("https://example.invalid/sample"),
        MailVariableType::Choice(words) => words
            .get(word % words.len().max(1))
            .map_or_else(|| Value::from(()), |word| Value::from(word.as_str())),
    }
}
