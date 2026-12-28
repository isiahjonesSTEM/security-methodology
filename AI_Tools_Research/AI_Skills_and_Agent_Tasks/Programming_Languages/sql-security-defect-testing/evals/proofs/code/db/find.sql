-- database: PostgreSQL 16
CREATE FUNCTION plant.find_batch(p_name text) RETURNS SETOF int AS $$
BEGIN
    RETURN QUERY EXECUTE 'SELECT batch_id FROM plant.batch WHERE name = ''' || p_name || '''';
END
$$ LANGUAGE plpgsql;
