-- MediRoute feature migration (run once after backing up medi_route)
-- Makes notification/hospital tables transactional and adds supporting indexes.
ALTER TABLE hospitals ENGINE=InnoDB;
ALTER TABLE notifications ENGINE=InnoDB;

-- Add indexes only if they do not already exist.
SET @idx_exists = (SELECT COUNT(1) FROM information_schema.statistics
 WHERE table_schema=DATABASE() AND table_name='notifications' AND index_name='idx_notifications_user_created');
SET @sql = IF(@idx_exists=0,
 'CREATE INDEX idx_notifications_user_created ON notifications(user_id, created_at)',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @idx_exists = (SELECT COUNT(1) FROM information_schema.statistics
 WHERE table_schema=DATABASE() AND table_name='hospitals' AND index_name='idx_hospitals_status');
SET @sql = IF(@idx_exists=0,
 'CREATE INDEX idx_hospitals_status ON hospitals(status)',
 'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Hospital discovery requires latitude/longitude values for each hospital.
-- Existing hospitals without coordinates will not appear in nearby results.

-- OpenStreetMap hospital coordination: store the preferred hospital on an emergency request.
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
