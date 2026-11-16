-- MediRoute OpenStreetMap + hospital coordination migration
-- Back up medi_route before running. Safe to run more than once on MySQL/MariaDB.

ALTER TABLE hospitals ENGINE=InnoDB;
ALTER TABLE notifications ENGINE=InnoDB;

-- Store a patient's preferred destination hospital against their active emergency request.
SET @schema_name = DATABASE();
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

SET @index_exists = (SELECT COUNT(*) FROM information_schema.statistics
 WHERE table_schema=@schema_name AND table_name='notifications' AND index_name='idx_notifications_user_created');
SET @sql = IF(@index_exists=0, 'CREATE INDEX idx_notifications_user_created ON notifications(user_id, created_at)', 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
