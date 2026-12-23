-- A lock on people for transactions of the project.
SET LOCAL lock_timeout = '2s';

-- Who these people are now, held until the end of the transaction: whoever joins, separates, erases,
-- blocks, or signs them out waits. A project calls it before it writes a row about a person, so that
-- the row never lands on a record that was closed in the same second.
--
-- It runs with the rights of the migrator: the tenant mode may not lock `person` and does not see
-- records that were joined into others. So it answers only about people who take or took part in the
-- organization of the transaction, itself or through the record they were joined into. For the
-- others there is no row, and nothing is locked. The organization is the one the row rules use: the
-- migrator writes the name of that setting into the comment of the function, which nobody else may
-- change. It is no argument: a caller could pass another organization.
--
-- `person_id` is the record that stayed. All records on the way to it are locked together, the
-- smaller number first, as everywhere in the module.
CREATE FUNCTION hold_people(asked UUID[])
RETURNS TABLE (asked_id UUID, person_id UUID, status TEXT, leaves_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT ROWS 1
AS $$
#variable_conflict use_column
DECLARE
    organization CONSTANT UUID := NULLIF(current_setting(split_part(
        obj_description('hold_people(uuid[])'::REGPROCEDURE, 'pg_proc'), ' ', 2), true), '')::UUID;
    wanted UUID[];
    held UUID[];
BEGIN
    FOR attempt IN 1..3 LOOP
        BEGIN
            held := NULL;
            LOOP
                -- Follow merges via primary key (`w.merged_into IS NOT NULL` on the worktable, not
                -- `p.merged_into IS NOT NULL` on `person`, so PostgreSQL does not scan the partial
                -- `person_merged_into` index across all organizations). Check membership per node
                -- via a correlated lookup on `membership (tenant_id, person_id)` rather than
                -- scanning every member of the organization.
                WITH RECURSIVE way (asked_id, id, merged_into, step) AS (
                    SELECT p.id, p.id, p.merged_into, 0
                    FROM unnest(asked) AS a (id)
                    JOIN person p ON p.id = a.id
                    UNION
                    SELECT w.asked_id, p.id, p.merged_into, w.step + 1
                    FROM way w
                    JOIN person p ON p.id = w.merged_into
                    WHERE w.merged_into IS NOT NULL AND w.step < 1000
                ),
                marked AS (
                    SELECT w.asked_id, w.id,
                           bool_or(mem.hit IS NOT NULL) OVER (PARTITION BY w.asked_id) AS known
                    FROM way w
                    LEFT JOIN LATERAL (
                        SELECT 1 AS hit FROM membership m
                        WHERE m.tenant_id = organization AND m.person_id = w.id
                        LIMIT 1
                    ) mem ON TRUE
                )
                SELECT array_agg(DISTINCT m.id ORDER BY m.id) INTO wanted
                FROM marked m
                WHERE m.known;
                EXIT WHEN held IS NOT DISTINCT FROM wanted;
                -- Somebody joined or separated them while this waited. The new number may be smaller
                -- than those held, so everything is given back and taken anew.
                IF held IS NOT NULL THEN
                    RAISE EXCEPTION USING ERRCODE = 'ND001';
                END IF;
                held := wanted;
                PERFORM FROM person p WHERE p.id = ANY (held) ORDER BY p.id FOR SHARE;
            END LOOP;
            IF held IS NULL THEN
                RETURN;
            END IF;
            RETURN QUERY
                WITH RECURSIVE way (asked_id, id, merged_into, status) AS (
                    SELECT p.id, p.id, p.merged_into, p.status FROM person p
                    WHERE p.id = ANY (asked) AND p.id = ANY (held)
                    UNION
                    SELECT w.asked_id, p.id, p.merged_into, p.status
                    FROM way w JOIN person p ON p.id = w.merged_into
                    WHERE w.merged_into IS NOT NULL
                )
                SELECT w.asked_id, w.id, w.status,
                       CASE WHEN w.status = 'leaving' THEN (
                           SELECT e.until FROM erasure_request e
                           WHERE e.person_id = w.id AND e.stage = 'waiting'
                       ) END
                FROM way w
                WHERE w.merged_into IS NULL;
            RETURN;
        EXCEPTION WHEN SQLSTATE 'ND001' THEN
            NULL;
        END;
    END LOOP;
    RAISE EXCEPTION USING ERRCODE = 'lock_not_available',
        MESSAGE = 'these people are being joined and separated again and again';
END
$$;
REVOKE EXECUTE ON FUNCTION hold_people(UUID[]) FROM PUBLIC;
