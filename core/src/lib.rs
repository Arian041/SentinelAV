//! sentinel-core — cœur natif de SentinelAV (zéro dépendance externe).
//!
//! ABI C exposé à Python via ctypes :
//!   core_init(rules)   rules = "name\x1fpattern\x1fci\x1e" répété (ci = '1' => insensible à la casse)
//!   core_scan(data,len) -> chaîne "name\x1fname\x1e..." des règles trouvées (NULL si aucune)
//!   core_entropy(data,len) -> f64
//!   core_free_string(ptr)
//!
//! Le matching multi-motifs est un automate d'Aho-Corasick construit à la volée.

use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::sync::{Mutex, OnceLock};

// ---------------------------------------------------------------- automate
struct Automaton {
    // goto: node -> (byte -> node)
    goto: Vec<HashMap<u8, usize>>,
    fail: Vec<usize>,
    out: Vec<Vec<usize>>, // node -> ids de motifs qui se terminent ici
    patterns: Vec<Vec<u8>>,
}

impl Automaton {
    fn build(patterns: Vec<Vec<u8>>) -> Automaton {
        let mut a = Automaton {
            goto: vec![HashMap::new()],
            fail: vec![0],
            out: vec![Vec::new()],
            patterns,
        };
        // trie
        for (id, pat) in a.patterns.iter().enumerate() {
            let mut node = 0;
            for &b in pat {
                let nxt = *a.goto[node].get(&b).unwrap_or(&usize::MAX);
                if nxt == usize::MAX {
                    let n = a.goto.len();
                    a.goto[node].insert(b, n);
                    a.goto.push(HashMap::new());
                    a.fail.push(0);
                    a.out.push(Vec::new());
                    node = n;
                } else {
                    node = nxt;
                }
            }
            a.out[node].push(id);
        }
        // liens de failure (BFS)
        let mut queue = std::collections::VecDeque::new();
        let root_children: Vec<usize> = a.goto[0].values().copied().collect();
        for c in root_children {
            queue.push_back(c);
        }
        while let Some(node) = queue.pop_front() {
            let transitions: Vec<(u8, usize)> = a.goto[node].iter().map(|(&b, &n)| (b, n)).collect();
            for (b, child) in transitions {
                queue.push_back(child);
                let mut f = a.fail[node];
                while f != 0 && !a.goto[f].contains_key(&b) {
                    f = a.fail[f];
                }
                let target = *a.goto[f].get(&b).unwrap_or(&0);
                a.fail[child] = if target != child { target } else { 0 };
                let mut outs = a.out[a.fail[child]].clone();
                a.out[child].append(&mut outs);
            }
        }
        a
    }

    fn search(&self, data: &[u8]) -> Vec<usize> {
        let mut found = Vec::new();
        let mut node = 0;
        for &b in data {
            while node != 0 && !self.goto[node].contains_key(&b) {
                node = self.fail[node];
            }
            node = *self.goto[node].get(&b).unwrap_or(&0);
            for &id in &self.out[node] {
                if !found.contains(&id) {
                    found.push(id);
                }
            }
        }
        found
    }
}

// ---------------------------------------------------------------- état global
struct State {
    auto: Automaton,
    names: Vec<String>,
}

static STATE: OnceLock<Mutex<Option<State>>> = OnceLock::new();

fn state() -> &'static Mutex<Option<State>> {
    STATE.get_or_init(|| Mutex::new(None))
}

fn to_lower_bytes(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// Initialise le moteur avec les règles. Format : "name\x1fpattern\x1fci\x1e" répété.
#[no_mangle]
pub extern "C" fn core_init(rules: *const c_char) -> i32 {
    if rules.is_null() {
        return -1;
    }
    let s = unsafe { CStr::from_ptr(rules) }.to_string_lossy().into_owned();
    let mut names = Vec::new();
    let mut patterns = Vec::new();
    for rec in s.split('\x1e') {
        if rec.is_empty() {
            continue;
        }
        let parts: Vec<&str> = rec.split('\x1f').collect();
        if parts.len() < 3 {
            continue;
        }
        // ci = insensible à la casse : le motif est stocké en minuscules et on cherchera
        // aussi dans une copie en minuscules des données au scan
        let ci = parts[2] == "1";
        let pat = parts[1].as_bytes().to_vec();
        patterns.push(if ci { to_lower_bytes(&pat) } else { pat });
        names.push(parts[0].to_string());
    }
    let auto = Automaton::build(patterns);
    let mut g = state().lock().unwrap();
    *g = Some(State { auto, names });
    0
}

/// Cherche les règles dans data. Retourne une chaîne allouée "name\x1f..." (à libérer avec core_free_string).
#[no_mangle]
pub extern "C" fn core_scan(data: *const u8, len: usize) -> *mut c_char {
    if data.is_null() {
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let g = state().lock().unwrap();
    let st = match g.as_ref() {
        Some(s) => s,
        None => return std::ptr::null_mut(),
    };
    let mut ids = st.auto.search(bytes);
    // recherche aussi dans la version en minuscules pour les règles ci
    let lower = to_lower_bytes(bytes);
    if lower != bytes {
        for id in st.auto.search(&lower) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    if ids.is_empty() {
        return std::ptr::null_mut();
    }
    ids.sort_unstable();
    let mut out = String::new();
    for id in ids {
        out.push_str(&st.names[id]);
        out.push('\x1f');
    }
    match CString::new(out) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Entropie de Shannon (0..8).
#[no_mangle]
pub extern "C" fn core_entropy(data: *const u8, len: usize) -> f64 {
    if data.is_null() || len == 0 {
        return 0.0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = len as f64;
    let mut ent = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Libère une chaîne allouée par core_scan.
#[no_mangle]
pub extern "C" fn core_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}
