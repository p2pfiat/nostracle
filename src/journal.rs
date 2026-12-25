//! The database file and its journal: a save writes only what changed.
//!
//! The db file (`events.json`) holds the whole state at one moment. The changes since then are
//! lines in the journal next to it (`events.journal`), each synced to disk before the save
//! returns. When the journal has grown as large as the db file, the state is written as a whole
//! again and the journal starts empty.
//!
//! The state decides what the oracle may still sign, so an old state is dangerous: a nonce handed
//! out twice leaks the key. Hence:
//! - the two files carry an id that ties them together, and a journal that is missing or belongs
//!   to another db file is an error, never ignored;
//! - versions before the journal cannot read this db file: they stop, instead of starting on a
//!   state without the changes in the journal. [`write_plain`] writes a file they can read.

use anyhow::{bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How a db file with a format starts. Older files are the bare state.
const MARK: &[u8] = b"{\"format\":";
/// How a db file of this version starts.
const MARK_2: &[u8] = b"{\"format\":2,";
/// A journal smaller than this never leads to a new db file.
const MIN_JOURNAL_LIMIT: u64 = 1 << 20;

/// A state made of entries that can be saved one by one.
pub trait Entries: Serialize + DeserializeOwned + Default {
    /// Hand every entry to `out`: the field, the key in it (empty for a single value), the value.
    fn each(&self, out: &mut Scan) -> serde_json::Result<()>;
    /// Set one entry to a value in JSON, or remove it (`None`).
    fn set(&mut self, field: &str, key: &str, value: Option<&str>) -> Result<()>;
}

/// `Entries::set` for a field that is a map.
pub fn put<T: DeserializeOwned>(map: &mut BTreeMap<String, T>, key: &str, value: Option<&str>) -> Result<()> {
    match value {
        Some(v) => map.insert(key.to_string(), serde_json::from_str(v)?),
        None => map.remove(key),
    };
    Ok(())
}

/// `Entries::set` for a single value. It is never removed, so `None` is an empty `Option`.
pub fn one<T: DeserializeOwned>(to: &mut T, value: Option<&str>) -> Result<()> {
    *to = serde_json::from_str(value.unwrap_or("null"))?;
    Ok(())
}

#[derive(Serialize)]
struct DbFile<'a, S> {
    format: u32,
    /// The journal with this id holds the changes since.
    id: &'a str,
    /// The journal whose changes are all in this file. It is still there after a crash between
    /// writing this file and starting the new journal.
    before: Option<&'a str>,
    state: &'a S,
}

#[derive(Deserialize)]
struct DbFileOwned<S> {
    id: String,
    before: Option<String>,
    state: S,
}

#[derive(Serialize, Deserialize)]
struct Header {
    journal: String,
}

/// One line of the journal: `[field, key, value or null]` for each entry that changed.
type Line = Vec<(String, String, Box<RawValue>)>;

struct Seen {
    hash: u64,
    round: u64,
}

/// Finds the entries that differ from what is on disk, by a hash of what was last written.
#[derive(Default)]
pub struct Scan {
    hasher: RandomState,
    /// Per field and key, as on disk.
    seen: HashMap<&'static str, HashMap<String, Seen>>,
    round: u64,
    buf: Vec<u8>,
    /// The changes of this round, as the inside of a journal line.
    line: Vec<u8>,
    changed: Vec<(&'static str, String, u64)>,
}

impl Scan {
    pub fn entry<T: Serialize + ?Sized>(
        &mut self,
        field: &'static str,
        key: &str,
        value: &T,
    ) -> serde_json::Result<()> {
        self.buf.clear();
        serde_json::to_writer(&mut self.buf, value)?;
        if !key.is_empty() && self.buf == b"null" {
            return Err(serde::ser::Error::custom(format!("{field} {key}: null would read as removed")));
        }
        let hash = self.hasher.hash_one(&self.buf);
        if let Some(seen) = self.seen.get_mut(field).and_then(|f| f.get_mut(key)) {
            seen.round = self.round;
            if seen.hash == hash {
                return Ok(());
            }
        }
        self.line.push(if self.line.is_empty() { b'[' } else { b',' });
        self.line.push(b'[');
        serde_json::to_writer(&mut self.line, field)?;
        self.line.push(b',');
        serde_json::to_writer(&mut self.line, key)?;
        self.line.push(b',');
        self.line.extend_from_slice(&self.buf);
        self.line.push(b']');
        self.changed.push((field, key.to_string(), hash));
        Ok(())
    }

    pub fn map<'a, T: Serialize + 'a>(
        &mut self,
        field: &'static str,
        entries: impl IntoIterator<Item = (&'a String, &'a T)>,
    ) -> serde_json::Result<()> {
        entries.into_iter().try_for_each(|(k, v)| self.entry(field, k, v))
    }

    /// Collect what changed in `state` into `line`. Nothing counts as saved until `saved`.
    fn collect<S: Entries>(&mut self, state: &S) -> serde_json::Result<()> {
        self.round += 1;
        self.line.clear();
        self.changed.clear();
        state.each(self)?;
        let round = self.round;
        for (field, keys) in &self.seen {
            for (key, _) in keys.iter().filter(|(_, s)| s.round != round) {
                self.line.push(if self.line.is_empty() { b'[' } else { b',' });
                serde_json::to_writer(&mut self.line, &(field, key, ()))?;
            }
        }
        if !self.line.is_empty() {
            self.line.extend_from_slice(b"]\n");
        }
        Ok(())
    }

    /// What `collect` found is on disk now.
    fn saved(&mut self) {
        let round = self.round;
        for keys in self.seen.values_mut() {
            keys.retain(|_, s| s.round == round);
        }
        for (field, key, hash) in self.changed.drain(..) {
            self.seen.entry(field).or_default().insert(key, Seen { hash, round });
        }
        self.line = Vec::new();
    }
}

/// Saves a state to its db file and journal.
pub struct Journal {
    db: PathBuf,
    /// Length of the journal, once this process wrote the db file. `None`: the next save writes
    /// the whole state, because this process does not know (any more) what is on disk.
    len: Option<u64>,
    limit: u64,
    scan: Scan,
}

pub fn journal_path(db: &Path) -> PathBuf {
    db.with_extension("journal")
}

impl Journal {
    pub fn new(db: &Path) -> Self {
        Self {
            db: db.to_path_buf(),
            len: None,
            limit: MIN_JOURNAL_LIMIT,
            scan: Scan::default(),
        }
    }

    /// Bring the disk up to `state`. After an error the disk holds the state of the last save, or
    /// that and what this save added; the next save then writes everything.
    pub fn save<S: Entries>(&mut self, state: &S) -> Result<()> {
        if let Some(len) = self.len {
            self.scan.collect(state)?;
            if self.scan.line.is_empty() {
                return Ok(());
            }
            let path = journal_path(&self.db);
            // Another length: somebody else wrote it. As before the journal, the last one wins.
            let ours = std::fs::metadata(&path).is_ok_and(|m| m.len() == len);
            let new_len = len + self.scan.line.len() as u64;
            if ours && new_len <= self.limit {
                self.len = None;
                append(&path, len, &self.scan.line).with_context(|| format!("append to {path:?}"))?;
                self.scan.saved();
                self.len = Some(new_len);
                return Ok(());
            }
        }
        self.write_all(state)
    }

    fn write_all<S: Entries>(&mut self, state: &S) -> Result<()> {
        self.len = None;
        let path = journal_path(&self.db);
        // One without a valid first line belongs to no db file: it is replaced as if it was absent.
        let before = read_optional(&path)?.and_then(|b| header_of(&b).ok());
        let id = format!("{:016x}", rand::random::<u64>());
        let mut header = serde_json::to_vec(&Header { journal: id.clone() })?;
        header.push(b'\n');
        // With no journal yet it comes first: then a db file of this version always has one, and
        // its absence always means that something is lost.
        if before.is_none() {
            replace(&path, |f| f.write_all(&header))?;
        }
        let file = DbFile { format: 2, id: &id, before: before.as_deref(), state };
        replace(&self.db, |f| serde_json::to_writer(f, &file).map_err(Into::into))?;
        if before.is_some() {
            // The state is safe already. Without the new journal the next save writes it again.
            if let Err(e) = replace(&path, |f| f.write_all(&header)) {
                log::warn!("start a new journal: {e:#}");
                return Ok(());
            }
        }
        let size = std::fs::metadata(&self.db)?.len();
        self.scan = Scan::default();
        self.scan.collect(state)?;
        self.scan.saved();
        self.limit = size.max(MIN_JOURNAL_LIMIT);
        self.len = Some(header.len() as u64);
        Ok(())
    }
}

/// Append `line` to the journal of length `len`, and wait until it is on disk.
fn append(path: &Path, len: u64, line: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().append(true).open(path)?;
    let res = f.write_all(line).and_then(|()| f.sync_data());
    if res.is_err() {
        // best effort: the caller takes the change back, so it should not return at a restart
        let _ = f.set_len(len).and_then(|()| f.sync_data());
    }
    res
}

/// Write a file next to `path`, sync it, and put it in the place of `path`.
fn replace(path: &Path, write: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<()>) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let go = || -> std::io::Result<()> {
        let mut f = BufWriter::new(File::create(&tmp)?);
        write(&mut f)?;
        f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // the two files refer to each other, so their order on disk matters
        #[cfg(unix)]
        File::open(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(())
    };
    go().with_context(|| format!("write {path:?}"))
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {path:?}")),
    }
}

fn header_of(journal: &[u8]) -> Result<String> {
    let first = journal.split(|b| *b == b'\n').next().unwrap_or_default();
    let h: Header = serde_json::from_slice(first).context("the journal has no valid first line")?;
    Ok(h.journal)
}

/// Whether the db file may be used without the journal that belongs to it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    Refuse,
    /// Only for a db file restored from a backup, right before the nonces skip ahead.
    Accept,
}

/// Read a state. Never writes, so it is safe while another process saves.
pub fn load<S: Entries>(db: &Path, missing: Missing) -> Result<S> {
    let mut tries = 0;
    loop {
        match load_once(db, missing) {
            // a save can replace both files between our two reads
            Err(e) if tries < 5 && e.is::<Unmatched>() => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

#[derive(Debug)]
struct Unmatched(String);
impl std::fmt::Display for Unmatched {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Unmatched {}

fn load_once<S: Entries>(db: &Path, missing: Missing) -> Result<S> {
    let path = journal_path(db);
    let bytes = std::fs::read(db).with_context(|| format!("read {db:?}"))?;
    let journal = read_optional(&path)?;
    let unmatched = |what: &str| {
        Unmatched(format!(
            "{path:?} {what} {db:?}: starting without its changes could reuse a nonce and leak the key. \
             Put the journal that belongs to it back. After restoring a backup, run `bump-nonces` first."
        ))
    };
    if !bytes.starts_with(MARK) {
        // written before there was a journal; an empty one is left by a crash in the first save
        if journal.is_some_and(|j| j.split_inclusive(|b| *b == b'\n').nth(1).is_some()) && missing == Missing::Refuse {
            bail!(unmatched("is not of"));
        }
        return serde_json::from_slice(&bytes).with_context(|| format!("parse {db:?}"));
    }
    ensure!(bytes.starts_with(MARK_2), "{db:?} has an unknown format: a newer version wrote it");
    let file: DbFileOwned<S> = serde_json::from_slice(&bytes).with_context(|| format!("parse {db:?}"))?;
    let mut state = file.state;
    let journal_id = match journal.as_deref().map(header_of) {
        Some(Err(e)) if missing == Missing::Refuse => return Err(e).with_context(|| format!("read {path:?}")),
        id => id.and_then(Result::ok),
    };
    match (journal, journal_id) {
        (Some(j), Some(id)) if id == file.id => replay(&mut state, &j).with_context(|| format!("read {path:?}"))?,
        (_, Some(id)) if file.before.as_ref() == Some(&id) => {}
        _ if missing == Missing::Accept => log::warn!("using {db:?} without a journal"),
        (None, _) => bail!(unmatched("is missing for")),
        _ => bail!(unmatched("is not of")),
    }
    Ok(state)
}

fn replay<S: Entries>(state: &mut S, journal: &[u8]) -> Result<()> {
    let lines: Vec<&[u8]> = journal.split_inclusive(|b| *b == b'\n').skip(1).collect();
    for (i, line) in lines.iter().enumerate() {
        let parsed = match serde_json::from_slice::<Line>(line) {
            Ok(l) if line.ends_with(b"\n") => l,
            // A crash cut off the last save, so nobody was told that it succeeded.
            _ if i + 1 == lines.len() => {
                log::warn!("the journal ends in an unfinished save: left out");
                break;
            }
            Ok(_) => unreachable!("only the last line can lack its end"),
            Err(e) => return Err(e).with_context(|| format!("line {}", i + 2)),
        };
        for (field, key, value) in parsed {
            let value = Some(value.get()).filter(|v| *v != "null");
            state.set(&field, &key, value).with_context(|| format!("line {}, {field} {key}", i + 2))?;
        }
    }
    Ok(())
}

/// Write `state` as versions before the journal read it.
pub fn write_plain<S: Entries>(state: &S, path: &Path) -> Result<()> {
    ensure!(!path.exists(), "{path:?} already exists");
    replace(path, |f| serde_json::to_writer(f, state).map_err(Into::into))
}

/// Make every save fail until `allow`, as a full disk would: directories stand where the files
/// have to come.
#[cfg(test)]
pub mod blocked {
    use super::*;

    pub fn block(db: &Path) {
        std::fs::create_dir(db.with_extension("json.tmp")).unwrap();
        let path = journal_path(db);
        if path.exists() {
            std::fs::rename(&path, db.with_extension("aside")).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
    }

    pub fn allow(db: &Path) {
        std::fs::remove_dir(db.with_extension("json.tmp")).unwrap();
        std::fs::remove_dir(journal_path(db)).unwrap();
        if db.with_extension("aside").exists() {
            std::fs::rename(db.with_extension("aside"), journal_path(db)).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
    struct Small {
        counter: u32,
        items: BTreeMap<String, String>,
        maybe: Option<u32>,
    }

    impl Entries for Small {
        fn each(&self, out: &mut Scan) -> serde_json::Result<()> {
            out.entry("counter", "", &self.counter)?;
            out.map("items", &self.items)?;
            out.entry("maybe", "", &self.maybe)
        }
        fn set(&mut self, field: &str, key: &str, value: Option<&str>) -> Result<()> {
            match field {
                "counter" => one(&mut self.counter, value),
                "items" => put(&mut self.items, key, value),
                "maybe" => one(&mut self.maybe, value),
                _ => bail!("unknown"),
            }
        }
    }

    fn read(db: &Path) -> Result<Small> {
        load(db, Missing::Refuse)
    }

    fn setup() -> (tempfile::TempDir, PathBuf, Small, Journal) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("events.json");
        let mut s = Small { counter: 1, ..Default::default() };
        for i in 0..200 {
            s.items.insert(format!("k{i}"), "x".repeat(100));
        }
        let mut j = Journal::new(&db);
        j.save(&s).unwrap();
        (dir, db, s, j)
    }

    #[test]
    fn a_save_writes_only_what_changed() {
        let (_dir, db, mut s, mut j) = setup();
        let (whole, start) = (std::fs::read(&db).unwrap(), std::fs::metadata(journal_path(&db)).unwrap().len());
        s.counter = 2;
        s.items.remove("k3");
        s.items.insert("new \"key\"\n".into(), "null".into());
        s.items.insert("k4".into(), "other".into());
        j.save(&s).unwrap();
        assert_eq!(std::fs::read(&db).unwrap(), whole, "the db file is left alone");
        let grown = std::fs::metadata(journal_path(&db)).unwrap().len() - start;
        assert!(grown < 200, "{grown} bytes");
        assert_eq!(read(&db).unwrap(), s);
        // nothing changed: nothing written
        j.save(&s).unwrap();
        assert_eq!(std::fs::metadata(journal_path(&db)).unwrap().len(), start + grown);
        // back to an earlier value is a change too
        s.items.insert("k4".into(), "x".repeat(100));
        s.items.insert("k3".into(), "again".into());
        j.save(&s).unwrap();
        assert_eq!(read(&db).unwrap(), s);
    }

    #[test]
    fn a_long_journal_becomes_a_new_db_file() {
        let (_dir, db, mut s, mut j) = setup();
        j.limit = 1_000;
        let mut rewrites = 0;
        let mut last = std::fs::read(&db).unwrap();
        for i in 0..100 {
            s.counter = i;
            s.items.insert(format!("k{}", i % 7), format!("{i}").repeat(30));
            j.save(&s).unwrap();
            assert_eq!(read(&db).unwrap(), s);
            let now = std::fs::read(&db).unwrap();
            if now != last {
                rewrites += 1;
                j.limit = 1_000;
                last = now;
            }
        }
        assert!((5..40).contains(&rewrites), "{rewrites}");
    }

    #[test]
    fn an_unfinished_save_is_left_out_and_a_damaged_one_refused() {
        let (_dir, db, mut s, mut j) = setup();
        s.counter = 2;
        j.save(&s).unwrap();
        let good = s.clone();
        let len = std::fs::metadata(journal_path(&db)).unwrap().len() as usize;
        s.counter = 3;
        s.items.insert("late".into(), "z".into());
        j.save(&s).unwrap();
        let all = std::fs::read(journal_path(&db)).unwrap();
        // cut off anywhere in the last line
        for cut in len..all.len() {
            std::fs::write(journal_path(&db), &all[..cut]).unwrap();
            assert_eq!(read(&db).unwrap(), good, "cut at {cut}");
        }
        // damage before the last line is not a crash
        let mut bad = all.clone();
        bad[len - 3] = b'#';
        std::fs::write(journal_path(&db), bad).unwrap();
        assert!(read(&db).is_err());

        // a new process does not write after a cut-off line, but starts anew
        std::fs::write(journal_path(&db), &all[..all.len() - 4]).unwrap();
        let mut s = read(&db).unwrap();
        s.counter = 9;
        Journal::new(&db).save(&s).unwrap();
        assert_eq!(read(&db).unwrap(), s);
    }

    /// Every moment a crash can leave between the two files, with an old state never coming back.
    #[test]
    fn a_crash_between_the_two_files_loses_nothing() {
        let (_dir, db, mut s, mut j) = setup();
        s.counter = 50;
        j.save(&s).unwrap();
        let old_journal = std::fs::read(journal_path(&db)).unwrap();
        s.counter = 60;
        j.write_all(&s).unwrap();
        // the db file was replaced, the journal not yet: its 50 must not undo the 60
        std::fs::write(journal_path(&db), &old_journal).unwrap();
        assert_eq!(read(&db).unwrap().counter, 60);
        // again, right after that crash
        let mut j = Journal::new(&db);
        s.counter = 61;
        j.write_all(&s).unwrap();
        std::fs::write(journal_path(&db), &old_journal).unwrap();
        assert_eq!(read(&db).unwrap().counter, 61);

        // the first save over an old file: only the empty journal is there
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("events.json");
        std::fs::write(&db, serde_json::to_vec(&s).unwrap()).unwrap();
        std::fs::write(journal_path(&db), &old_journal[..old_journal.iter().position(|b| *b == b'\n').unwrap() + 1]).unwrap();
        assert_eq!(read(&db).unwrap(), s);
        Journal::new(&db).save(&s).unwrap();
        assert_eq!(read(&db).unwrap(), s);
    }

    #[test]
    fn files_that_do_not_belong_together_are_refused() {
        let (_dir, db, mut s, mut j) = setup();
        let backup = std::fs::read(&db).unwrap();
        s.counter = 7;
        j.save(&s).unwrap();
        let backup_journal = std::fs::read(journal_path(&db)).unwrap();
        for i in 8..10 {
            s.counter = i;
            j.write_all(&s).unwrap();
        }
        // an old db file under a newer journal, an old file format, and no journal at all
        std::fs::write(&db, &backup).unwrap();
        assert!(read(&db).unwrap_err().to_string().contains("bump-nonces"));
        s.counter = 10;
        j.save(&s).unwrap();
        std::fs::write(&db, serde_json::to_vec(&s).unwrap()).unwrap();
        let mut with_change = std::fs::read(journal_path(&db)).unwrap();
        with_change.extend_from_slice(b"[[\"counter\",\"\",11]]\n");
        std::fs::write(journal_path(&db), with_change).unwrap();
        assert!(read(&db).is_err());
        std::fs::write(&db, &backup).unwrap();
        std::fs::remove_file(journal_path(&db)).unwrap();
        assert!(read(&db).is_err());
        assert_eq!(load::<Small>(&db, Missing::Accept).unwrap().counter, 1);
        // a backup of both files is complete
        std::fs::write(journal_path(&db), backup_journal).unwrap();
        assert_eq!(read(&db).unwrap().counter, 7);
    }

    #[test]
    fn a_newer_format_is_named() {
        let (_dir, db, _, _) = setup();
        let next = String::from_utf8(std::fs::read(&db).unwrap()).unwrap().replacen(":2,", ":3,", 1);
        std::fs::write(&db, next).unwrap();
        for missing in [Missing::Refuse, Missing::Accept] {
            let e = load::<Small>(&db, missing).unwrap_err().to_string();
            assert!(e.contains("unknown format"), "{e}");
        }
    }

    /// `bump-nonces` after a restore: it reads the db file alone, and its save works again.
    #[test]
    fn a_journal_without_a_first_line_stops_only_a_normal_start() {
        for junk in ["", "{\"jour", "junk\n[[\"counter\",\"\",9]]\n"] {
            let (_dir, db, _, _) = setup();
            std::fs::write(journal_path(&db), junk).unwrap();
            assert!(read(&db).is_err(), "{junk:?}");
            let mut s: Small = load(&db, Missing::Accept).unwrap();
            assert_eq!(s.counter, 1);
            s.counter = 1000;
            Journal::new(&db).save(&s).unwrap();
            assert_eq!(read(&db).unwrap(), s);
        }
    }

    #[test]
    fn an_empty_option_is_not_a_removed_entry() {
        let (_dir, db, mut s, mut j) = setup();
        for v in [Some(4), None, Some(5), None] {
            s.maybe = v;
            j.save(&s).unwrap();
            assert_eq!(read(&db).unwrap(), s);
        }
        assert!(one(&mut s.counter, None).is_err(), "a number cannot be empty");
        // in a map the two would look the same on disk, so it cannot be saved
        let mut scan = Scan::default();
        let map = BTreeMap::from([("k".to_string(), None::<u32>)]);
        assert!(scan.map("items", &map).is_err());
    }

    #[test]
    fn a_failed_save_is_made_good_by_the_next() {
        let (_dir, db, mut s, mut j) = setup();
        let before = s.clone();
        blocked::block(&db);
        s.counter = 5;
        assert!(j.save(&s).is_err());
        assert!(j.save(&s).is_err());
        blocked::allow(&db);
        assert_eq!(read(&db).unwrap(), before);
        j.save(&s).unwrap();
        assert_eq!(read(&db).unwrap(), s);
        // somebody else wrote the files in the meantime: the last one wins, as a whole
        Journal::new(&db).save(&before).unwrap();
        s.counter = 6;
        j.save(&s).unwrap();
        assert_eq!(read(&db).unwrap(), s);
    }

    /// `status` runs next to the oracle every few minutes.
    #[test]
    fn reading_while_another_process_saves() {
        let (_dir, db, mut s, mut j) = setup();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|t| {
            t.spawn(|| {
                let mut last = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    // Windows can refuse to open a file that is being replaced
                    let Ok(now) = read(&db).map(|s| s.counter) else {
                        assert!(cfg!(windows));
                        continue;
                    };
                    assert!(now >= last, "{now} after {last}");
                    last = now;
                }
            });
            for i in 2..300 {
                s.counter = i;
                // Windows can refuse to replace a file that is being read
                let res = if i % 5 == 0 { j.write_all(&s) } else { j.save(&s) };
                assert!(res.is_ok() || cfg!(windows), "{res:?}");
            }
            done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }
}
