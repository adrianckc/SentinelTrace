PRAGMA application_id = 0x53545243;
PRAGMA user_version = 1;

CREATE TABLE sessions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 label TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('basic','packet','timeline')),
 origin TEXT NOT NULL, scope TEXT NOT NULL, note TEXT NOT NULL, dns_port INTEGER,
 saved_us INTEGER NOT NULL, version TEXT NOT NULL,
 first_us INTEGER, last_us INTEGER, events INTEGER NOT NULL, alerts INTEGER NOT NULL,
 active INTEGER NOT NULL, peak INTEGER NOT NULL, limited INTEGER NOT NULL,
 row_count INTEGER NOT NULL, digest TEXT NOT NULL, source_hash TEXT NOT NULL,
 UNIQUE (scope,source_hash)
);
CREATE INDEX session_time ON sessions(scope,kind,first_us,last_us);

-- Store raw rows outside the search index. "pos" is the zero-based row
-- number including control records. "seq" is a source event reference.
CREATE TABLE records (
 sid INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
 pos INTEGER NOT NULL, body TEXT NOT NULL, frame BLOB,
 PRIMARY KEY (sid,pos)
) WITHOUT ROWID;
CREATE TABLE events (
 sid INTEGER NOT NULL, pos INTEGER NOT NULL, seq INTEGER,
 ts INTEGER NOT NULL, category TEXT NOT NULL, event TEXT NOT NULL,
 pid INTEGER, birth TEXT, image TEXT, detail TEXT NOT NULL,
 proto TEXT, port_a INTEGER, port_b INTEGER, flow TEXT, local_ep TEXT,
 evidence TEXT, valid_from INTEGER, valid_until INTEGER,
 score INTEGER, rule TEXT, disposition TEXT, searchable TEXT NOT NULL,
 PRIMARY KEY (sid,pos), UNIQUE(sid,seq),
 FOREIGN KEY (sid,pos) REFERENCES records(sid,pos) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX chronology ON events(ts DESC,sid DESC,pos DESC);
CREATE INDEX process_time ON events(pid,ts DESC);
CREATE INDEX category_time ON events(category,ts DESC);
CREATE INDEX rule_time ON events(rule,ts DESC) WHERE rule IS NOT NULL;
CREATE INDEX flows ON events(flow,ts) WHERE flow IS NOT NULL;
CREATE INDEX pairs_source ON events(sid,category,ts);

CREATE TABLE indicators (
 kind TEXT NOT NULL, value TEXT NOT NULL, sid INTEGER NOT NULL,
 pos INTEGER NOT NULL, ts INTEGER NOT NULL,
 PRIMARY KEY (kind,value,sid,pos),
 FOREIGN KEY (sid,pos) REFERENCES events(sid,pos) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX pivot_session ON indicators(sid,kind,value);
CREATE TABLE pairings (
 sid INTEGER NOT NULL, pos INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('matched','ambiguous','unmatched')),
 reason TEXT NOT NULL, peer_sid INTEGER, peer_pos INTEGER, delta_us INTEGER,
 candidates INTEGER NOT NULL,
 PRIMARY KEY(sid,pos),
 FOREIGN KEY(sid,pos) REFERENCES events(sid,pos) ON DELETE CASCADE,
 FOREIGN KEY(peer_sid,peer_pos) REFERENCES events(sid,pos),
 CHECK((state='matched') = (peer_sid IS NOT NULL AND peer_pos IS NOT NULL AND delta_us IS NOT NULL))
) WITHOUT ROWID;
CREATE INDEX pairs_state ON pairings(sid,state);
