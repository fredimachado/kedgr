# State and migrations

- Run history maintenance at the terminal write. Report maintenance failure
  independently so it cannot block admission or fail the operation.
- A new state column needs a numbered schema step that alters an existing
  database so an upgraded agent can open its state.
  The bootstrap schema declares the column too,
  so a fresh database does not replay the ALTER. Two branches that both bump
  the schema version renumber when one rebases onto the other.
- Enforce closed state sets with CHECK constraints, including byte lengths
  with `length(CAST(x AS BLOB))`, integer types with `typeof(x)='integer'`
  and non-empty required blobs. SQLite text length and GLOB stop at NUL,
  and an INTEGER column alone still accepts REAL values.
