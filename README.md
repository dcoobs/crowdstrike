# CrowdStrike Falcon Module for Munkireport

This module gives info on the CrowdStrike Falcon sensor for a given machine. The data comes from the `/Applications/Falcon.app/Contents/Resources/falconctl stats` command.

Version 3.0 is required for CrowdStrike sensor versions 6.11 and greater. Use version 2.3 for older sensor versions.

![CrowdStrike Listing](https://raw.githubusercontent.com/dcoobs/crowdstrike/master/images/CrowdStrikeListing.png)  
Included are widgets for sensor versions:  
![Sensor Versions Widget](https://raw.githubusercontent.com/dcoobs/crowdstrike/master/images/sensorversion_widget.PNG)  
and for uninstall protection:  
![Uninstall Protection Widget](https://raw.githubusercontent.com/dcoobs/crowdstrike/master/images/uninstallprotection_widget.PNG)

## Overview

Enhanced CrowdStrike Falcon module for MunkiReport providing comprehensive security and compliance monitoring across macOS clients.

## Configuration

- **Falcon console links**: Set your CrowdStrike region in `config.php` (or via `CROWDSTRIKE_REGION` environment variable) so that the Sensor ID on the client tab links to the correct Falcon console host record. Options: `falcon` (US-1), `falcon.us-2` (US-2), `falcon.eu-1` (EU-1), `falcon.laggar.gcw` (US-gov-1). Default is `falcon`.

## Features

- **Core Monitoring**: Agent status, sensor versions, uninstall protection
- **Security Monitoring**: Full Disk Access, system extensions, network filters, web filters (FDA and tamper protection use sensor-reported values from `falconctl stats --plist` when available, otherwise alternative checks)
- **Operational Health**: Cloud connectivity, heartbeat monitoring, RFM detection
- **Compliance Scoring**: Server-side global status calculation for fleet health assessment
- **Zero Trust Assessment (ZTA)**: Optional overall, OS, and sensor_config scores when the ZTA integration is enabled and `/Library/Application Support/CrowdStrike/ZeroTrustAssessment/data.zta` is present on the device

## Table Schema

The module collects the following data fields:

### Core Fields (v4.1)
* sensor_id - VARCHAR(255) - Unique host ID of the client's sensor
* sensor_version - VARCHAR(255) - Version of the client's sensor
* customer_id - VARCHAR(255) - The customer ID checksum (CCID) for the sensor's instance
* sensor_operational - INT(11) - Boolean value for the sensor operational status. 1=Enabled 0=Disabled
* sensor_installguard - INT(11) - Boolean value for the sensor's uninstall protection policy. 1=Enabled 0=Disabled
* sensor_active - INT(11) - Boolean value for the sensor active status. 1=Enabled 0=Disabled
* system_extension_present - INT(11) - Boolean value for system extension presence. 1=Present 0=Absent
* system_extension_activated - INT(11) - Boolean value for system extension activation. 1=Activated 0=Not Activated
* installed - INT(11) - Installation status (null=legacy, 1=installed, 0=not installed)

### Enhanced Security Fields (v5.0.0)
* falcon_full_disk_access - INT(11) - Boolean value for Full Disk Access status. 1=Granted 0=Denied
* falcon_system_extension_approved - INT(11) - Boolean value for system extension approval status. 1=Approved 0=Not Approved
* falcon_network_filter_active - INT(11) - Boolean value for network filter status. 1=Active 0=Inactive
* falcon_web_filter_active - INT(11) - Boolean value for web filter status. 1=Active 0=Inactive
* falcon_service_management_configured - INT(11) - Boolean value for service management configuration. 1=Configured 0=Not Configured
* falcon_team_id_valid - INT(11) - Boolean value for team ID validation status. 1=Valid 0=Invalid
* falcon_non_removable_extension - INT(11) - Boolean value for non-removable extension status. 1=Non-removable 0=Removable
* falcon_rfm_status - INT(11) - Boolean value for Reduced Functionality Mode status. 1=RFM Active 0=Normal
* falcon_safe_mode - INT(11) - Boolean value for safe mode detection. 1=Safe Mode 0=Normal Mode
* falcon_cloud_connected - INT(11) - Boolean value for cloud connectivity status. 1=Connected 0=Disconnected
* falcon_heartbeat_active - INT(11) - Boolean value for heartbeat monitoring status. 1=Active 0=Inactive
* falcon_network_traffic_filtering - INT(11) - Boolean value for network traffic filtering status. 1=Active 0=Inactive
* falcon_macos_compatible - INT(11) - Boolean value for macOS compatibility status. 1=Compatible 0=Incompatible
* falcon_installation_paths_valid - INT(11) - Boolean value for installation path validation. 1=Valid 0=Invalid
* falcon_global_status - INT(11) - Calculated global compliance score. 1=OK 0=Issues

### Zero Trust Assessment (ZTA) fields (v5.1, optional)
* overall_zta_score - INT(11) - Overall ZTA score (when data.zta present)
* os_zta_score - INT(11) - OS ZTA score
* sensor_zta_score - INT(11) - Sensor configuration ZTA score

## Global Status

The module automatically calculates a global compliance score (0 or 1) based on 13 fields:

**Fields that must be 1 for OK status (11 total):**
- Sensor active
- Install protection enabled
- Full Disk Access granted
- System extension approved
- Network filter active
- Service management configured
- Team ID valid
- Non-removable extension (only for macOS 15+ / Sequoia)
- Cloud connected
- Heartbeat active
- Network traffic filtering
- macOS compatible
- Installation paths valid

**Fields that must be 0 for OK status (2 total):**
- RFM status (Reduced Functionality Mode)
- Safe mode

**Calculation Logic:**
- Status = 1 (OK) when ALL 11 positive fields are 1 AND ALL 2 negative fields are 0
- Status = 0 (Issues) when ANY field has incorrect value
- Calculation happens server-side when data is processed
- Only calculates for devices where CrowdStrike is installed (installed = 1)
- Web filter active is not included in the global status calculation
- Non-removable extension is only required for macOS 15+ (Sequoia) devices

## Widgets

16 comprehensive widgets for monitoring:

### Core Status Widgets
- **Global Status Overview** - Fleet-wide compliance summary
- **Sensor Active** - Active sensor count and status
- **Uninstall Protection** - Protection status across devices
- **System Extensions** - Extension presence and activation

### Security Compliance Widgets
- **Full Disk Access** - TCC permission status
- **System Extension Approved** - Extension approval status
- **Network Filter Active** - Network filtering status
- **Web Filter Active** - Web filtering status
- **Service Management** - Service configuration status
- **Team ID Valid** - Team ID validation status

### Operational Health Widgets
- **RFM Status** - Reduced Functionality Mode detection
- **Cloud Connected** - Cloud connectivity status
- **Heartbeat Active** - Heartbeat monitoring status
- **Sensor Versions** - Version distribution graph
- **Network Traffic Filtering** - Traffic filtering status

### ZTA Widget
- **ZTA Score** - Zero Trust Assessment overall score distribution (when ZTA integration is enabled on devices)

## Version History

- **v5.2.0**: Sensor version no longer set to placeholder "found" (parse falconctl info for real version). Uninstall Protection treats plist `installGuard` "Enabled" as On. ZTA widget: button deep links fixed (BETWEEN range + hash handling), bargraph bars clickable to listing by score, risk widget moved to 3rd on report. Falcon "View in Falcon" link uses path `/host-management/hosts/` for current console URL.
- **v5.1.0**: ZTA scores (overall, os, sensor_config), Falcon console links (configurable region), plist-based FDA and tamper protection when `falconctl stats --plist` is available
- **v5.0.0**: Major enhancement with comprehensive security and compliance monitoring, 16 new fields, 15 widgets, and server-side global status calculation
- **v4.1**: Latest GitHub release - fixes for sensor operational and installguard booleans
- **v4.0**: General rewrite with YAML widgets and listing
- **v3.9**: Sensor operational data fixes
- **v3.8**: New sensor operational data and widgets
- **v3.0**: v6 sensor support
- **v2.3**: Locale and tooltip fixes

## License

MIT License - see LICENSE file for details.
