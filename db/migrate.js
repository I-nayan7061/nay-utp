/**
 * db/migrate.js — Standalone Database Migration Runner CLI
 * Migrates existing .security_data/*.json structures into SQLite
 */

'use strict';

const { getDatabase, migrateFromJSON, DB_PATH } = require('./database');

console.log('\n=============================================================');
console.log('  🛡️  SENTIQ — RELATIONAL DATABASE MIGRATION ENGINE');
console.log('=============================================================\n');
console.log(`  📁 Target Database: ${DB_PATH}`);

try {
  const db = getDatabase();
  console.log('  ✅ Database connection and schema initialized.');

  const stats = migrateFromJSON(db);

  console.log('\n  📊 MIGRATION SUMMARY:');
  console.log(`     • Users Migrated:            ${stats.usersMigrated}`);
  console.log(`     • Threat Indicators Migrated: ${stats.threatsMigrated}`);
  console.log(`     • Assets Migrated:           ${stats.assetsMigrated}`);
  console.log(`     • Detection Rules Migrated:  ${stats.rulesMigrated}`);
  console.log(`     • Incidents Migrated:        ${stats.incidentsMigrated}`);
  console.log(`     • Telemetry Events Migrated: ${stats.eventsMigrated}`);
  console.log(`     • Audit Logs Migrated:       ${stats.auditLogsMigrated}`);
  console.log(`     • Response Actions Migrated: ${stats.responseActionsMigrated}`);

  // Verification checks
  const tables = ['users', 'roles', 'permissions', 'threat_indicators', 'assets', 'detection_rules', 'incidents', 'security_events', 'audit_logs', 'notifications', 'response_actions'];
  console.log('\n  🔍 VERIFIED TABLE ROW COUNTS:');
  for (const t of tables) {
    const row = db.prepare(`SELECT COUNT(*) AS count FROM ${t}`).get();
    console.log(`     ✓ Table '${t}': ${row.count} records`);
  }

  console.log('\n=============================================================');
  console.log('  🎉 DATABASE MIGRATION COMPLETED SUCCESSFULLY!');
  console.log('=============================================================\n');
} catch (err) {
  console.error('\n❌ Fatal Migration Error:', err);
  process.exit(1);
}
