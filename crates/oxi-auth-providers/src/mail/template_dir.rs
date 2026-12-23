//! Templates from files: `<kind>/<language>.subject.txt`, `<kind>/<language>.txt` and
//! `<kind>/<language>.html`.

use std::collections::BTreeMap;
use std::path::Path;

use oxi_auth_core::mail::{Language, MailKind};
use uuid::Uuid;

use super::templates::{MailTemplate, TemplateProblem, TemplateProblems};

/// Longer than any suffix comes first: `.txt` is also the end of `.subject.txt`.
const SUFFIXES: [&str; 3] = [".subject.txt", ".txt", ".html"];

/// Read all templates of the project (`place` is `None`) or of one place. Blocks, so call it at
/// startup. A stray file is an error: most likely its name is misspelt.
pub fn read_template_dir(
    dir: &Path,
    place: Option<Uuid>,
) -> Result<Vec<MailTemplate>, TemplateProblems> {
    let mut templates = Vec::new();
    let mut problems = Vec::new();
    match read_kinds(dir) {
        Ok(kinds) => {
            for (kind, files) in kinds {
                collect(place, &kind, files, &mut templates, &mut problems);
            }
        }
        Err(problem) => problems.push(problem),
    }
    TemplateProblems::or_ok(problems)?;
    Ok(templates)
}

type Files = BTreeMap<String, String>;

fn read_kinds(root: &Path) -> Result<Vec<(String, Files)>, TemplateProblem> {
    let mut kinds = Vec::new();
    for (kind, path) in entries(root, root)? {
        let mut files = Files::new();
        for (file, path) in entries(root, &path)? {
            let source =
                std::fs::read_to_string(&path).map_err(|err| unreadable(root, &path, &err))?;
            files.insert(file, source);
        }
        kinds.push((kind, files));
    }
    Ok(kinds)
}

fn entries(root: &Path, dir: &Path) -> Result<Vec<(String, std::path::PathBuf)>, TemplateProblem> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|err| unreadable(root, dir, &err))? {
        let entry = entry.map_err(|err| unreadable(root, dir, &err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        found.push((name, entry.path()));
    }
    found.sort();
    Ok(found)
}

/// Names the path inside the directory. Where the directory itself is, the caller knows.
fn unreadable(root: &Path, path: &Path, err: &std::io::Error) -> TemplateProblem {
    let inside = path.strip_prefix(root).unwrap_or(path);
    let name = if inside.as_os_str().is_empty() {
        "the directory".to_owned()
    } else {
        inside.display().to_string()
    };
    TemplateProblem::whole(name, format!("cannot be read: {err}"))
}

fn collect(
    place: Option<Uuid>,
    kind_name: &str,
    files: Files,
    templates: &mut Vec<MailTemplate>,
    problems: &mut Vec<TemplateProblem>,
) {
    let Ok(kind) = MailKind::project(kind_name) else {
        problems.push(TemplateProblem::whole(kind_name, "is not a kind of mail"));
        return;
    };
    let mut languages: BTreeMap<Language, [Option<String>; 3]> = BTreeMap::new();
    for (file, source) in files {
        let parsed = SUFFIXES.iter().enumerate().find_map(|(index, suffix)| {
            let language = file.strip_suffix(suffix)?.parse::<Language>().ok()?;
            Some((language, index))
        });
        match parsed {
            Some((language, index)) => {
                if let Some(slot) = languages.entry(language).or_default().get_mut(index) {
                    *slot = Some(source);
                }
            }
            None => problems.push(TemplateProblem::whole(
                format!("{kind_name}/{file}"),
                "is not a template file",
            )),
        }
    }
    for (language, parts) in languages {
        match parts {
            [Some(subject), Some(text), Some(html)] => templates.push(MailTemplate {
                place,
                kind: kind.clone(),
                language,
                subject,
                text,
                html,
            }),
            _ => problems.push(TemplateProblem::whole(
                format!("{kind_name}/{language}"),
                "needs a subject, a text and an HTML file",
            )),
        }
    }
}
