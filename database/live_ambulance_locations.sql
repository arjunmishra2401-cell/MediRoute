-- MediRoute live ambulance location migration
-- Select your existing MediRoute database before running this script.
-- In phpMyAdmin, select medi_route, open the SQL tab, paste this script, and run it.
-- This table deliberately does not declare a foreign key because the existing drivers
-- table's exact key type was not included in the uploaded ZIP.

CREATE TABLE IF NOT EXISTS ambulance_locations (
    driver_id INT NOT NULL PRIMARY KEY,
    latitude DECIMAL(10, 7) NOT NULL,
    longitude DECIMAL(10, 7) NOT NULL,
    is_online TINYINT(1) NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_ambulance_online_updated (is_online, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
