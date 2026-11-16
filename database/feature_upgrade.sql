-- MediRoute feature upgrade migration
-- BACK UP medi_route before running. Safe to run more than once on MySQL 8.
-- Select the medi_route database in phpMyAdmin before executing.

ALTER TABLE users ENGINE=InnoDB;
ALTER TABLE drivers ENGINE=InnoDB;
ALTER TABLE ambulances ENGINE=InnoDB;
ALTER TABLE ambulance_assignments ENGINE=InnoDB;
ALTER TABLE ambulance_locations ENGINE=InnoDB;
ALTER TABLE emergency_requests ENGINE=InnoDB;
ALTER TABLE hospitals ENGINE=InnoDB;
ALTER TABLE notifications ENGINE=InnoDB;

SET @schema_name = DATABASE();

-- Emergency priority
SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='priority');
SET @sql = IF(@column_exists=0,
 'ALTER TABLE emergency_requests ADD COLUMN priority ENUM(''critical'',''high'',''normal'') NOT NULL DEFAULT ''normal'' AFTER emergency_type',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Emergency contact name
SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='emergency_contact_name');
SET @sql = IF(@column_exists=0,
 'ALTER TABLE emergency_requests ADD COLUMN emergency_contact_name VARCHAR(100) NULL',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Emergency contact phone
SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='emergency_contact_phone');
SET @sql = IF(@column_exists=0,
 'ALTER TABLE emergency_requests ADD COLUMN emergency_contact_phone VARCHAR(20) NULL',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Preferred hospital fields (idempotent)
SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='selected_hospital_name');
SET @sql = IF(@column_exists=0, 'ALTER TABLE emergency_requests ADD COLUMN selected_hospital_name VARCHAR(150) NULL', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='selected_hospital_address');
SET @sql = IF(@column_exists=0, 'ALTER TABLE emergency_requests ADD COLUMN selected_hospital_address VARCHAR(255) NULL', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='selected_hospital_latitude');
SET @sql = IF(@column_exists=0, 'ALTER TABLE emergency_requests ADD COLUMN selected_hospital_latitude DECIMAL(10,7) NULL', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='selected_hospital_longitude');
SET @sql = IF(@column_exists=0, 'ALTER TABLE emergency_requests ADD COLUMN selected_hospital_longitude DECIMAL(10,7) NULL', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @column_exists = (SELECT COUNT(*) FROM information_schema.columns
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND column_name='selected_hospital_source');
SET @sql = IF(@column_exists=0, 'ALTER TABLE emergency_requests ADD COLUMN selected_hospital_source VARCHAR(40) NULL', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

CREATE TABLE IF NOT EXISTS emergency_events (
    id BIGINT NOT NULL AUTO_INCREMENT,
    emergency_id INT NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    description VARCHAR(500) NOT NULL,
    actor_user_id INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_emergency_events_request_time (emergency_id, created_at),
    KEY idx_emergency_events_actor (actor_user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET @index_exists = (SELECT COUNT(*) FROM information_schema.statistics
 WHERE table_schema=@schema_name AND table_name='emergency_requests' AND index_name='idx_emergency_priority_status');
SET @sql = IF(@index_exists=0,
 'CREATE INDEX idx_emergency_priority_status ON emergency_requests(priority, status, created_at)',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @index_exists = (SELECT COUNT(*) FROM information_schema.statistics
 WHERE table_schema=@schema_name AND table_name='notifications' AND index_name='idx_notifications_user_created');
SET @sql = IF(@index_exists=0,
 'CREATE INDEX idx_notifications_user_created ON notifications(user_id, created_at)',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Existing requests remain intact; old records receive the default priority 'normal'.
