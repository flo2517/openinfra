-- ADR-078 Amendment 1: the metering epoch the Control Plane accepted. One row at most; the date is final.
CREATE TABLE IF NOT EXISTS metering_epoch (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    starts_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
