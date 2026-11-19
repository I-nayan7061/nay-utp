/**
 * engine/threatFeedSyncer.js — Real-Time Live Threat Intelligence Syncer
 * Pulls authentic, real-time indicators and vulnerabilities from:
 * 1. CISA Known Exploited Vulnerabilities (KEV) Catalog (Official US CISA Feed)
 * 2. Proofpoint / Emerging Threats Live Active Malicious IP Blocklist
 */

'use strict';

class ThreatFeedSyncer {
  constructor(db, broadcastFn) {
    this.db = db;
    this.broadcast = broadcastFn || (() => {});
    this.syncing = false;
    this.ensureSources();
  }

  ensureSources() {
    try {
      this.db.prepare(`
        INSERT OR IGNORE INTO threat_sources (id, name, source_type, url, confidence_rating, created_at)
        VALUES 
          ('src-cisa-kev', 'CISA Known Exploited Vulnerabilities', 'osint', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 0.98, datetime('now')),
          ('src-emerging-threats', 'Proofpoint Emerging Threats Live Blocklist', 'osint', 'https://rules.emergingthreats.net', 0.95, datetime('now'))
      `).run();
    } catch (_) {}
  }

  async syncAll(limitPerSource = 50) {
    if (this.syncing) {
      return { status: 'already_syncing', message: 'Sync in progress' };
    }
    this.syncing = true;
    const results = {
      cisa: { fetched: 0, inserted: 0 },
      emergingThreats: { fetched: 0, inserted: 0 },
      timestamp: new Date().toISOString()
    };

    try {
      // 1. Sync CISA KEV (Real Live Exploited Vulnerabilities)
      try {
        const cisaRes = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {
          headers: { 'User-Agent': 'NAY-Threat-Intel/2.5' },
          signal: AbortSignal.timeout(12000)
        });
        if (cisaRes.ok) {
          const data = await cisaRes.json();
          if (data && Array.isArray(data.vulnerabilities)) {
            // Sort by most recent dateAdded
            const recents = data.vulnerabilities
              .sort((a, b) => new Date(b.dateAdded) - new Date(a.dateAdded))
              .slice(0, limitPerSource);

            results.cisa.fetched = recents.length;
            const insertStmt = this.db.prepare(`
              INSERT OR REPLACE INTO threat_indicators (
                id, indicator_value, indicator_type, threat_type, category,
                severity, confidence, actor, cve, origin_country,
                protocol, port, status, description, source_id,
                created_at, updated_at, classification, first_observed, last_observed
              ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?
              )
            `);

            for (const item of recents) {
              const id = `cisa-${item.cveID.toLowerCase()}`;
              const now = new Date().toISOString();
              const sev = item.knownRansomwareCampaignUse === 'Known' ? 'critical' : 'high';
              const conf = item.knownRansomwareCampaignUse === 'Known' ? 98 : 92;

              insertStmt.run(
                id,
                item.cveID,
                'CVE',
                `${item.vendorProject} ${item.product} Exploit`,
                'Known Exploited Vulnerability',
                sev,
                conf,
                item.knownRansomwareCampaignUse === 'Known' ? 'Ransomware Group' : 'Active Threat Actor',
                item.cveID,
                'Global',
                'HTTPS',
                443,
                'active',
                item.shortDescription || item.vulnerabilityName,
                'src-cisa-kev',
                now,
                now,
                'known_malicious',
                item.dateAdded || now,
                now
              );
              results.cisa.inserted++;
            }
          }
        }
      } catch (err) {
        console.error('[ThreatFeedSyncer] CISA KEV fetch failed:', err.message);
      }

      // 2. Sync Emerging Threats Live Blocked Malicious IPs
      try {
        const etRes = await fetch('https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt', {
          headers: { 'User-Agent': 'NAY-Threat-Intel/2.5' },
          signal: AbortSignal.timeout(12000)
        });
        if (etRes.ok) {
          const text = await etRes.text();
          const ips = text
            .split('\n')
            .map(l => l.trim())
            .filter(l => l && !l.startsWith('#') && /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/.test(l))
            .slice(0, limitPerSource);

          results.emergingThreats.fetched = ips.length;
          const insertStmt = this.db.prepare(`
            INSERT OR REPLACE INTO threat_indicators (
              id, indicator_value, indicator_type, threat_type, category,
              severity, confidence, actor, cve, origin_country,
              protocol, port, status, description, source_id,
              created_at, updated_at, classification, first_observed, last_observed
            ) VALUES (
              ?, ?, ?, ?, ?,
              ?, ?, ?, ?, ?,
              ?, ?, ?, ?, ?,
              ?, ?, ?, ?, ?
            )
          `);

          for (const ip of ips) {
            const id = `et-ip-${ip.replace(/\./g, '-')}`;
            const now = new Date().toISOString();

            insertStmt.run(
              id,
              ip,
              'IP',
              'Active C2 / Botnet Ingress',
              'Malicious Network Node',
              'critical',
              95,
              'Emerging Threats Feed',
              'N/A',
              'Unknown',
              'TCP',
              0,
              'active',
              `Live malicious IP confirmed actively engaged in malicious C2 or scanning activities.`,
              'src-emerging-threats',
              now,
              now,
              'known_malicious',
              now,
              now
            );
            results.emergingThreats.inserted++;
          }
        }
      } catch (err) {
        console.error('[ThreatFeedSyncer] Emerging Threats fetch failed:', err.message);
      }

      // Broadcast update to real-time clients via SSE
      const totalNew = results.cisa.inserted + results.emergingThreats.inserted;
      if (totalNew > 0) {
        this.broadcast('threat_feed_updated', {
          message: `Live threat feed synced: ${results.cisa.inserted} CISA CVEs and ${results.emergingThreats.inserted} Emerging Threats active IPs ingested.`,
          data: results,
          timestamp: new Date().toISOString()
        });
      }

      return {
        status: 'success',
        totalInserted: totalNew,
        details: results
      };
    } finally {
      this.syncing = false;
    }
  }
}

module.exports = ThreatFeedSyncer;
