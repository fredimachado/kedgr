# State and migrations

- Run history maintenance at the terminal write. Report maintenance failure
  independently so it cannot block admission or fail the operation.
- A new state column needs a numbered schema step that alters an existing
  database so an upgraded agent can open its state.
  The bootstrap schema declares the column too,
  so a fresh database does not replay the ALTER. Two branches that both bump
  the schema version renumber when one rebases onto the other.
