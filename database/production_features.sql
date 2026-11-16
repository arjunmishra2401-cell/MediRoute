-- MediRoute production feature migration (MySQL 8.0+/MariaDB compatible)
-- BACK UP the database before running. Select medi_route in phpMyAdmin.
-- Convert tables involved in transactional dispatch to InnoDB.
ALTER TABLE users ENGINE=InnoDB;
ALTER TABLE drivers ENGINE=InnoDB;
ALTER TABLE ambulances ENGINE=InnoDB;
ALTER TABLE ambulance_assignments ENGINE=InnoDB;
ALTER TABLE emergency_requests ENGINE=InnoDB;
ALTER TABLE ambulance_locations ENGINE=InnoDB;

-- S3 object key for optional emergency attachment. The bucket remains private.
ALTER TABLE emergency_requests ADD COLUMN IF NOT EXISTS attachment_key VARCHAR(512) NULL;

-- Useful indexes (the supplied schema already includes dispatch and location indexes).
CREATE INDEX idx_emergency_patient_created ON emergency_requests (patient_id, created_at);
CREATE INDEX idx_location_online_fresh ON ambulance_locations (is_online, updated_at);
