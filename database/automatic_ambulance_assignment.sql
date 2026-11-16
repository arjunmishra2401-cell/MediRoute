-- MediRoute automatic nearest-ambulance assignment migration
-- BACK UP medi_route first. Select medi_route in phpMyAdmin, SQL tab, run this once.
-- Existing rows are preserved. MySQL 8.4 supports ADD COLUMN IF NOT EXISTS.

ALTER TABLE ambulance_assignments
    ADD COLUMN IF NOT EXISTS response_status ENUM('pending','accepted','rejected')
    NOT NULL DEFAULT 'pending';

-- InnoDB enables transactions/row locking for safer dispatch state changes.
ALTER TABLE ambulance_assignments ENGINE=InnoDB;
ALTER TABLE ambulances ENGINE=InnoDB;
ALTER TABLE drivers ENGINE=InnoDB;
ALTER TABLE emergency_requests ENGINE=InnoDB;

CREATE INDEX idx_aa_emergency_response
    ON ambulance_assignments (emergency_id, response_status, completed_at);
CREATE INDEX idx_ambulance_driver_status
    ON ambulances (driver_id, status);
CREATE INDEX idx_driver_availability
    ON drivers (availability);

CREATE TABLE IF NOT EXISTS ambulance_locations (
    driver_id INT NOT NULL PRIMARY KEY,
    latitude DECIMAL(10,7) NOT NULL,
    longitude DECIMAL(10,7) NOT NULL,
    is_online TINYINT(1) NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_ambulance_online_updated (is_online, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
