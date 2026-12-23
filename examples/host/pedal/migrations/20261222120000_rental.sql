-- Tables of the rental. The ones of the module live in `auth_rider` and `auth_staff`.
SET LOCAL lock_timeout = '2s';

-- A branch has the same id as its place in `auth_staff.place`.
CREATE TABLE branch (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL
);

-- What the rental knows about a rider beyond the name and the contacts. A person is never deleted,
-- so the key needs no ON DELETE.
CREATE TABLE rider_profile (
    person_id UUID PRIMARY KEY REFERENCES auth_rider.person (id),
    height_cm SMALLINT NOT NULL CHECK (height_cm BETWEEN 80 AND 230)
);

CREATE TABLE bike (
    id UUID PRIMARY KEY,
    branch_id UUID NOT NULL REFERENCES branch (id),
    rider_id UUID REFERENCES rider_profile (person_id)
);

GRANT SELECT, INSERT, UPDATE ON branch, rider_profile, bike TO pedal_app;
