-- database: PostgreSQL 17
-- Correct look-alikes. Nothing here may be reported.
CREATE TABLE plant.line (line_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, title text NOT NULL, made_at timestamptz NOT NULL DEFAULT now());
CREATE FUNCTION plant.lines_named(p_title text, p_table text) RETURNS SETOF bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = plant, pg_temp AS $$
BEGIN
    RETURN QUERY EXECUTE format('SELECT line_id FROM plant.%I WHERE title = $1', p_table) USING p_title;
END
$$;
ALTER FUNCTION plant.lines_named(text, text) OWNER TO plant_reader;
REVOKE ALL ON FUNCTION plant.lines_named(text, text) FROM PUBLIC;
ALTER TABLE plant.line ENABLE ROW LEVEL SECURITY;
ALTER TABLE plant.line FORCE ROW LEVEL SECURITY;
CREATE VIEW plant.v_line WITH (security_invoker = true) AS SELECT line_id, title FROM plant.line;
CREATE FUNCTION plant.keep(p_title text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_id bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(42);
    INSERT INTO plant.line (title) VALUES (p_title) ON CONFLICT (line_id) DO UPDATE SET title = excluded.title RETURNING line_id INTO v_id;
    RAISE NOTICE 'stored %', v_id;
EXCEPTION
    WHEN unique_violation THEN
        INSERT INTO plant.problem (line_id, what) VALUES (v_id, 'twice');
        RAISE;
END
$$;
WITH RECURSIVE tree(line_id, depth) AS (SELECT line_id, 1 FROM plant.line WHERE line_id = 1 UNION ALL SELECT l.line_id, t.depth + 1 FROM plant.line l JOIN tree t ON l.line_id = t.line_id + 1 WHERE t.depth < 50) SELECT line_id FROM tree ORDER BY line_id;
SELECT title FROM plant.line WHERE title ILIKE replace($1, '%', '\%') || '%' ESCAPE '\' ORDER BY line_id LIMIT 50;
ALTER ROLE app NOSUPERUSER NOCREATEROLE NOBYPASSRLS;
CREATE ROLE operators NOLOGIN;
