-- database: PostgreSQL 16
CREATE FUNCTION take(p_id int, p_kg numeric) RETURNS void AS $$
DECLARE
    v_have numeric;
BEGIN
    SELECT kg INTO v_have FROM stock WHERE item_id = p_id FOR UPDATE;
    PERFORM pg_sleep(1);
    UPDATE stock SET kg = v_have - p_kg WHERE item_id = p_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'no item'; END IF;
END
$$ LANGUAGE plpgsql;
