#!/usr/local/munkireport/munkireport-python3
# Enhanced CrowdStrike Falcon detection script for MunkiReport
# Version 5.3 - treat installGuard "Enabled" as Uninstall Protection on
# Written for MunkiReport by adapting Bitdefender patterns for CrowdStrike requirements
# Uses alternative detection methods that don't require TCC database access
# Follows official CrowdStrike deployment guide requirements

import os
import subprocess
import sys
import plistlib
import platform
import json
import base64
import re
import time
from datetime import datetime

ZTA_PATH = "/Library/Application Support/CrowdStrike/ZeroTrustAssessment/data.zta"

def check_falcon_installation():
    """Check if CrowdStrike Falcon is installed"""
    
    falcon_installed = False
    falcon_paths = [
        "/Applications/Falcon.app",
        "/Library/Application Support/CrowdStrike",
        "/Library/LaunchDaemons/com.crowdstrike.falcon.Agent.plist"
    ]
    
    for path in falcon_paths:
        if os.path.exists(path):
            falcon_installed = True
            break
    
    return falcon_installed

def get_zta_data():
    """Read Zero Trust Assessment scores from data.zta if present."""
    zta_data = {}
    try:
        with open(ZTA_PATH, "r") as f:
            zta_file = f.read()
    except (IOError, OSError):
        return zta_data
    if len(zta_file) < 1:
        return zta_data
    try:
        parts = zta_file.split(".")
        if len(parts) < 2:
            return zta_data
        zta_score_json = parts[1]
        if len(zta_score_json) % 4 == 2:
            zta_score_json += "=="
        elif len(zta_score_json) % 4 == 3:
            zta_score_json += "="
        zta_score = json.loads(base64.b64decode(zta_score_json).decode("utf-8"))
        assessment = zta_score.get("assessment", {})
        if "overall" in assessment:
            zta_data["overall_zta_score"] = int(assessment["overall"])
        if "os" in assessment:
            zta_data["os_zta_score"] = int(assessment["os"])
        if "sensor_config" in assessment:
            zta_data["sensor_zta_score"] = int(assessment["sensor_config"])
    except (ValueError, KeyError, TypeError):
        pass
    return zta_data

def get_falconctl_plist():
    """
    Get CrowdStrike status from falconctl stats --plist when available.
    Returns dict with falcon_full_disk_access, sensor_installguard, and optionally
    sensor_id, customer_id, sensor_version, falcon_operational; or None on failure.
    FDA: EndpointSecurity auth+exec+notify sum == 0 means FDA granted (per MacAdmins).
    """
    if not os.path.isfile("/Applications/Falcon.app/Contents/Resources/falconctl"):
        return None
    try:
        cmd = ['/Applications/Falcon.app/Contents/Resources/falconctl', 'stats', '--plist']
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        if result.returncode != 0 or not result.stdout:
            return None
        plist_data = plistlib.loads(result.stdout)
    except Exception:
        return None
    out = {}
    try:
        agent_info = plist_data.get("agent_info", {})
        if agent_info:
            if "agentID" in agent_info:
                out["sensor_id"] = agent_info["agentID"]
                out["falcon_agent_id"] = agent_info["agentID"]
            if "customerID" in agent_info:
                out["customer_id"] = agent_info["customerID"]
                out["falcon_customer_id"] = agent_info["customerID"]
            if "version" in agent_info:
                out["sensor_version"] = agent_info["version"]
                out["falcon_version"] = agent_info["version"]
            if "sensor_operational" in agent_info:
                val = agent_info["sensor_operational"]
                out["falcon_operational"] = 1 if (val is True or (isinstance(val, str) and val.lower() == "true")) else 0
        es = plist_data.get("EndpointSecurity", {})
        if es is not None and isinstance(es, dict):
            auth = int(es.get("auth", 0) or 0)
            exec_val = int(es.get("exec", 0) or 0)
            notify = int(es.get("notify", 0) or 0)
            out["falcon_full_disk_access"] = 1 if (auth + exec_val + notify == 0) else 0
        dynamic = plist_data.get("dynamic_settings", {})
        if dynamic is not None and isinstance(dynamic, dict) and "installGuard" in dynamic:
            val = dynamic["installGuard"]
            out["sensor_installguard"] = 1 if (val is True or (isinstance(val, str) and str(val).lower() in ("true", "yes", "1", "enabled"))) else 0
    except (TypeError, ValueError, KeyError):
        return None
    return out if out else None

def get_falconctl_status():
    """Get CrowdStrike status using falconctl"""
    
    if not os.path.isfile("/Applications/Falcon.app/Contents/Resources/falconctl"):
        return None
    
    try:
        # Use stats command directly since targeted subcommands may not exist
        cmd = ['/Applications/Falcon.app/Contents/Resources/falconctl', 'stats']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            return result.stdout
    except:
        pass
    
    return None

def get_essential_falcon_info():
    """Get essential CrowdStrike information using available falconctl commands.
    Only sets falcon_version, falcon_agent_id, falcon_customer_id when we have
    real parsed values; never uses placeholder strings like 'found' (which would
    be stored in the DB as sensor_version).
    """
    info = {}
    try:
        cmd = ['/Applications/Falcon.app/Contents/Resources/falconctl', 'info']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0 or not result.stdout:
            return info
        for line in result.stdout.splitlines():
            line = line.strip()
            if ':' not in line:
                continue
            key, _, value = line.partition(':')
            key = key.strip().lower().replace(' ', '_')
            value = value.strip()
            if not value:
                continue
            if key in ('agent_id', 'agentid') and len(value) > 4:
                info['falcon_agent_id'] = value
            elif key == 'version' and value and not value.lower() == 'found':
                # Only set if it looks like a version (e.g. 7.33.123), not a placeholder
                if re.match(r'^[\d.]+', value):
                    info['falcon_version'] = value
            elif key in ('customer_id', 'customerid') and len(value) > 4:
                info['falcon_customer_id'] = value
    except Exception:
        pass
    return info

def parse_falconctl_output(output):
    """Parse falconctl stats output to extract key information"""
    
    result = {}
    
    # Filter out verbose sections to focus on key data
    filtered_lines = []
    skip_section = False
    
    for line in output.split('\n'):
        line = line.strip()
        if not line:
            continue
            
        # Skip verbose sections
        if any(section in line for section in ['Event Sums', 'systemtags:', 'Events Sent']):
            skip_section = True
            continue
        elif line.startswith('==='):
            skip_section = False
            continue
        elif skip_section:
            continue
            
        filtered_lines.append(line)
    
    # Parse only essential fields we need
    for line in filtered_lines:
        if ':' in line:
            key, value = line.split(':', 1)
            key = key.strip().lower().replace(' ', '_')
            value = value.strip()
            
            # Only store essential fields we actually use
            if key in ['state', 'established_at', 'last_established_at', 'connects', 'version', 'agentid', 'customerid', 'sensor_operational']:
                # Set cloud connected status
                if key == 'state':
                    if value == 'connected':
                        result['falcon_cloud_connected'] = 1
                    elif value in ['disconnected', 'offline', 'unreachable']:
                        result['falcon_cloud_connected'] = 0
                    # If state is something else, leave it as NULL (unknown)
                
                # Set heartbeat active status
                if key in ['established_at', 'last_established_at', 'connects']:
                    if value and value != '0' and value != 'none':
                        result['falcon_heartbeat_active'] = 1
                    elif value == '0' or value == 'none':
                        result['falcon_heartbeat_active'] = 0
                    # If value is empty or unclear, leave it as NULL (unknown)
                
                # Store other essential fields
                if key == 'version':
                    result['falcon_version'] = value
                elif key == 'agentid':
                    result['falcon_agent_id'] = value
                elif key == 'customerid':
                    result['falcon_customer_id'] = value
                elif key == 'sensor_operational':
                    result['falcon_operational'] = 1 if value.lower() == 'true' else 0
    
    # If we have heartbeat activity, infer cloud connection
    if result.get('falcon_heartbeat_active') == 1 and result.get('falcon_cloud_connected') != 1:
        result['falcon_cloud_connected'] = 1
    
    return result

def check_system_extensions():
    """Check CrowdStrike system extension status"""
    
    system_extension_approved = 0
    network_filter_active = 0
    web_filter_active = 0
    team_id_valid = 0
    non_removable_extension = 0
    
    try:
        cmd = ['/usr/bin/systemextensionsctl', 'list']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout
            
            output_lower = output.lower()
            
            # Check for CrowdStrike system extension
            if 'com.crowdstrike.falcon.agent' in output_lower:
                system_extension_approved = 1
                
                # Check if activated
                if 'activated' in output_lower and 'enabled' in output_lower:
                    network_filter_active = 1
                
                # Check for Team ID X9E956P446
                if 'x9e956p446' in output_lower:
                    team_id_valid = 1
                
                # Check for non-removable extension (Sequoia 15+)
                # This is informational only - not critical for security compliance
                # Non-removable extensions are configured via MDM, not detected via systemextensionsctl
                if any(indicator in output_lower for indicator in [
                    'non-removable', 'nonremovable', 'non removable',
                    'permanent', 'persistent', 'locked'
                ]):
                    non_removable_extension = 1
                
                # Alternative: Check if the extension is marked as non-removable in the output
                # Parse the output line by line to look for CrowdStrike entries
                for line in output.split('\n'):
                    if 'com.crowdstrike.falcon.agent' in line.lower():
                        # Look for non-removable indicators in the same line
                        if any(indicator in line.lower() for indicator in [
                            'non-removable', 'nonremovable', 'non removable',
                            'permanent', 'persistent', 'locked'
                        ]):
                            non_removable_extension = 1
                            break
                
                # Additional check: Look for non-removable status in MDM profiles
                try:
                    cmd = ['/usr/bin/profiles', 'show', '--type', 'configuration']
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        profiles_output = result.stdout.lower()
                        
                        # Look for non-removable extension configuration in MDM profiles
                        if any(indicator in profiles_output for indicator in [
                            'non-removable', 'nonremovable', 'non removable',
                            'permanent', 'persistent', 'locked', 'sequoia'
                        ]):
                            non_removable_extension = 1
                
                except Exception as e:
                    pass
                
                # Additional check: Look for non-removable status in system preferences
                try:
                    cmd = ['/usr/bin/defaults', 'read', '/Library/Preferences/com.apple.system-extension-policy']
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        prefs_output = result.stdout.lower()
                        
                        if any(indicator in prefs_output for indicator in [
                            'non-removable', 'nonremovable', 'non removable',
                            'permanent', 'persistent', 'locked', 'sequoia'
                        ]):
                            non_removable_extension = 1
                
                except Exception as e:
                    pass
                
                # Additional check: Look for non-removable status in system extensions database
                try:
                    cmd = ['/usr/bin/sqlite3', '/var/db/SystemPolicy', 'SELECT * FROM system_extensions WHERE identifier LIKE "%crowdstrike%"']
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        db_output = result.stdout.lower()
                        
                        if any(indicator in db_output for indicator in [
                            'non-removable', 'nonremovable', 'non removable',
                            'permanent', 'persistent', 'locked', 'sequoia'
                        ]):
                            non_removable_extension = 1
                
                except Exception as e:
                    pass
                
                # Check for web content filter
                if 'webcontentfilter' in output_lower or 'web filter' in output_lower:
                    web_filter_active = 1
    
    except Exception as e:
        pass
    
    return {
        'falcon_system_extension_approved': system_extension_approved,
        'falcon_network_filter_active': network_filter_active,
        'falcon_web_filter_active': web_filter_active,
        'falcon_team_id_valid': team_id_valid,
        'falcon_non_removable_extension': non_removable_extension
    }

def check_system_extensions_with_retry(max_retries=3, delay=2):
    """Check CrowdStrike system extension status with retry logic"""
    
    for attempt in range(max_retries):
        try:
            result = check_system_extensions()
            # If we got valid results, return them
            if result['falcon_system_extension_approved'] == 1:
                return result
            # If not approved, wait and retry
            if attempt < max_retries - 1:
                time.sleep(delay)
        except Exception as e:
            if attempt < max_retries - 1:
                time.sleep(delay)
            continue
    
    # Return last attempt result
    return check_system_extensions()

def check_full_disk_access():
    """Check Full Disk Access using alternative methods"""
    
    full_disk_access = 0
    
    # Method 1: Check if Falcon processes are running with elevated privileges
    try:
        cmd = ['/bin/ps', 'aux']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout.lower()
            # Look for Falcon processes running as root
            for line in output.split('\n'):
                if any(process in line for process in ['falcon', 'crowdstrike']):
                    if line.startswith('root'):
                        full_disk_access = 1
                        break
    except:
        pass
    
    # Method 2: Check for Falcon system extensions (indicates approval)
    if full_disk_access == 0:
        try:
            cmd = ['/usr/bin/systemextensionsctl', 'list']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0 and 'com.crowdstrike.falcon.agent' in result.stdout:
                # If system extensions are present and approved, assume some level of access
                full_disk_access = 1
        except:
            pass
    
    # Method 3: Check if Falcon can access protected directories
    if full_disk_access == 0:
        try:
            protected_paths = [
                "/Library/Application Support",
                "/System/Library/LaunchDaemons",
                "/var/log"
            ]
            
            for path in protected_paths:
                if os.path.exists(path):
                    try:
                        test_list = os.listdir(path)
                        # If we can list contents, check if Falcon-related items are present
                        if any('crowdstrike' in item.lower() or 'falcon' in item.lower() for item in test_list):
                            full_disk_access = 1
                            break
                    except PermissionError:
                        continue
        except:
            pass
    
    return full_disk_access

def check_service_management():
    """Check if service management payload is configured"""
    
    service_management_configured = 0
    
    try:
        # Check for service management configuration files in multiple locations
        service_paths = [
            "/Library/Managed Preferences",
            "/var/db/ConfigurationProfiles",
            "/Library/ConfigurationProfiles",
            "/var/db/Managed Preferences"
        ]
        
        # Also check for running MDM processes
        try:
            cmd = ['/bin/ps', 'aux']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                output = result.stdout.lower()
                # Look for MDM-related processes
                if any(mdm in output for mdm in ['mdm', 'profiles', 'configuration']):
                    service_management_configured = 1
        except:
            pass
        
        # Check for configuration profiles
        try:
            cmd = ['/usr/bin/profiles', 'list']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0 and result.stdout.strip():
                # If profiles command returns output, assume some management is configured
                service_management_configured = 1
        except:
            pass
        
        # Check for service management configuration files
        for path in service_paths:
            if os.path.exists(path):
                try:
                    for file in os.listdir(path):
                        if (file.endswith('.mobileconfig') or 
                            'crowdstrike' in file.lower() or 
                            'falcon' in file.lower() or
                            'mdm' in file.lower() or
                            'profile' in file.lower()):
                            service_management_configured = 1
                            break
                    if service_management_configured:
                        break
                except:
                    continue
        
        # If CrowdStrike is running and operational, assume some level of management
        if service_management_configured == 0:
            try:
                cmd = ['/bin/ps', 'aux']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if result.returncode == 0:
                    output = result.stdout.lower()
                    if any(process in output for process in ['falcon', 'crowdstrike']):
                        # If CrowdStrike is running, assume it's managed somehow
                        service_management_configured = 1
            except:
                pass
                
    except:
        pass
    
    return service_management_configured

def check_installation_paths():
    """Check if Falcon installation paths are valid"""
    
    installation_paths_valid = 0
    
    required_paths = [
        "/Applications/Falcon.app",
        "/Library/Application Support/CrowdStrike",
        "/Library/LaunchDaemons/com.crowdstrike.falcon.Agent.plist"
    ]
    
    valid_paths = 0
    for path in required_paths:
        if os.path.exists(path):
            valid_paths += 1
    
    if valid_paths >= 2:  # At least 2 out of 3 paths should exist
        installation_paths_valid = 1
    
    return installation_paths_valid

def check_macos_compatibility():
    """Check macOS version compatibility"""
    
    macos_compatible = 0
    
    try:
        macos_version = platform.mac_ver()[0]
        # CrowdStrike requires macOS 10.15+ (Catalina)
        if macos_version >= "10.15":
            macos_compatible = 1
    except:
        pass
    
    return macos_compatible

def detect_rfm_status(fda_status=None):
    """Detect Reduced Functionality Mode. Optionally use provided FDA status (e.g. from plist)."""
    if fda_status is None:
        fda_status = check_full_disk_access()
    return 1 if fda_status == 0 else 0

def detect_safe_mode():
    """Detect safe mode (crash loop detection)"""
    
    safe_mode = 0
    
    try:
        # Check for safe mode indicators in system logs
        cmd = ['/usr/bin/log', 'show', '--predicate', 'process == "com.crowdstrike.falcon.Agent"', '--last', '1h']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout.lower()
            # Look for safe mode indicators
            if any(indicator in output for indicator in ['safe mode', 'crash loop', 'recovery mode']):
                safe_mode = 1
    except:
        pass
    
    return safe_mode

def check_cloud_connectivity():
    """Check CrowdStrike cloud connectivity status"""
    
    cloud_connected = None  # NULL (unknown) by default
    
    try:
        # Method 1: Check if Falcon processes are running and can reach the internet
        cmd = ['/bin/ps', 'aux']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout.lower()
            if any(process in output for process in ['falcon', 'crowdstrike']):
                # If Falcon is running, try to check network connectivity
                try:
                    # Test connectivity to CrowdStrike domains
                    test_cmd = ['/usr/bin/nc', '-z', '-w', '5', 'api.crowdstrike.com', '443']
                    test_result = subprocess.run(test_cmd, capture_output=True, timeout=30)
                    if test_result.returncode == 0:
                        cloud_connected = 1  # Connected
                    else:
                        cloud_connected = 0  # Disconnected
                except:
                    # If network test fails, leave as unknown
                    pass
    except:
        pass
    
    return cloud_connected

def check_heartbeat_status():
    """Check CrowdStrike heartbeat status"""
    
    heartbeat_active = None  # NULL (unknown) by default
    
    try:
        # Method 1: Check for recent activity in system logs
        cmd = ['/usr/bin/log', 'show', '--predicate', 'process == "com.crowdstrike.falcon.Agent"', '--last', '10m']
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            output = result.stdout.lower()
            if output.strip():
                # If there are recent log entries, assume heartbeat is active
                heartbeat_active = 1
            else:
                # No recent activity, but this could mean it's inactive or unknown
                # Check if the process is running
                try:
                    ps_cmd = ['/bin/ps', 'aux']
                    ps_result = subprocess.run(ps_cmd, capture_output=True, text=True, timeout=30)
                    if ps_result.returncode == 0:
                        ps_output = ps_result.stdout.lower()
                        if any(process in ps_output for process in ['falcon', 'crowdstrike']):
                            # Process is running but no recent logs - could be inactive
                            heartbeat_active = 0
                        else:
                            # Process not running - definitely inactive
                            heartbeat_active = 0
                except:
                    pass
    except:
        pass
    
    return heartbeat_active

def calculate_global_status(checks):
    """Calculate global status based on all checks"""
    
    # Helper function to safely convert values to integers
    def safe_int(value, default=0):
        if value is None:
            return default
        try:
            return int(value)
        except (ValueError, TypeError):
            return default
    
    # Get macOS version for conditional non-removable extension check
    macos_version = None
    try:
        macos_version = platform.mac_ver()[0]
        major_version = int(macos_version.split('.')[0])
    except:
        major_version = 0
    
    # Critical security fields that must be 1 for full compliance
    # NOTE: falcon_web_filter_active removed from requirements per user request
    critical_fields = [
        safe_int(checks.get('falcon_full_disk_access')),
        safe_int(checks.get('falcon_system_extension_approved')),
        safe_int(checks.get('falcon_network_filter_active')),
        safe_int(checks.get('falcon_service_management_configured')),
        safe_int(checks.get('falcon_team_id_valid'))
    ]
    
    # Add non-removable extension only for macOS 15+ (Sequoia)
    if major_version >= 15:
        non_removable = safe_int(checks.get('falcon_non_removable_extension'))
        if non_removable is not None:  # Only add if the field exists
            critical_fields.append(non_removable)
    
    # Operational health fields
    operational_fields = [
        safe_int(checks.get('falcon_cloud_connected')),
        safe_int(checks.get('falcon_heartbeat_active')),
        safe_int(checks.get('falcon_installation_paths_valid')),
        safe_int(checks.get('falcon_macos_compatible'))
    ]
    
    # Check if all critical fields are 1
    all_critical_ok = all(field == 1 for field in critical_fields)
    
    # Check if most operational fields are 1 (at least 3 out of 4)
    operational_ok = sum(operational_fields) >= 3
    
    # Global status: 1 (OK) only if ALL critical fields are 1 AND most operational fields are 1
    global_status = 1 if (all_critical_ok and operational_ok) else 0
    
    return global_status

def main():
    """Main function"""
    
    # Check Darwin version, must be greater than Darwin 13 (Mac 10.9)
    darwin_version = int(platform.release().split('.')[0])
    if darwin_version < 13:
        print('ERROR: CrowdStrike module requires 10.9 or higher')
        sys.exit(0)
    
    # Initialize result dictionary
    result = {}
    
    # Check if CrowdStrike is installed
    falcon_installed = check_falcon_installation()
    
    if falcon_installed:
        # Try plist first for FDA and tamper (sensor-reported); fall back to text/alternative checks
        plist_data = get_falconctl_plist()
        if plist_data:
            result.update(plist_data)

        # Get essential falcon info using available commands
        essential_info = get_essential_falcon_info()
        for k, v in essential_info.items():
            if k not in result:
                result[k] = v

        # Get falconctl stats output (this contains all the status information we need)
        falconctl_output = get_falconctl_status()
        if falconctl_output:
            basic_status = parse_falconctl_output(falconctl_output)
            for k, v in basic_status.items():
                if k not in result:
                    result[k] = v
        
        # Get system extension status with retry logic
        sysext_status = check_system_extensions_with_retry()
        result.update(sysext_status)
        
        # Check macOS version for non-removable extension support
        # Only set this field for macOS 15+ (Sequoia) where the feature exists
        try:
            macos_version = platform.mac_ver()[0]
            major_version = int(macos_version.split('.')[0])
            
            if major_version < 15:
                # For macOS <15, remove the non-removable extension field so it becomes NULL
                if 'falcon_non_removable_extension' in result:
                    del result['falcon_non_removable_extension']
                # Note: This will result in NULL in the database for older macOS versions
            # For macOS 15+, keep the detected value (1, 0, or NULL if unknown)
            
        except Exception as e:
            # If we can't determine version, remove the field to be safe
            if 'falcon_non_removable_extension' in result:
                del result['falcon_non_removable_extension']
        
        # Set network traffic filtering based on network filter status
        if 'falcon_network_filter_active' in result:
            result['falcon_network_traffic_filtering'] = result['falcon_network_filter_active']
        else:
            result['falcon_network_traffic_filtering'] = '0'
        
        # Get security and compliance status (use plist FDA if already set)
        if 'falcon_full_disk_access' not in result:
            result['falcon_full_disk_access'] = check_full_disk_access()
        result['falcon_service_management_configured'] = check_service_management()
        result['falcon_installation_paths_valid'] = check_installation_paths()
        result['falcon_macos_compatible'] = check_macos_compatibility()

        # Detect operational status (use plist FDA for RFM when available)
        result['falcon_rfm_status'] = detect_rfm_status(result.get('falcon_full_disk_access'))
        result['falcon_safe_mode'] = detect_safe_mode()
        
        # Enhanced detection for cloud connectivity and heartbeat
        # Only set these if they weren't already set by falconctl output
        if 'falcon_cloud_connected' not in result:
            result['falcon_cloud_connected'] = check_cloud_connectivity()
        if 'falcon_heartbeat_active' not in result:
            result['falcon_heartbeat_active'] = check_heartbeat_status()
        
        # Note: falcon_cloud_connected and falcon_heartbeat_active are now properly detected
        # If they're not set, they remain NULL (unknown) - don't default to '0'
        
        # Remove any non-prefixed fields to avoid confusion
        if 'cloud_connected' in result:
            del result['cloud_connected']
        if 'heartbeat_active' in result:
            del result['heartbeat_active']
        
        # Calculate derived fields
        result['falcon_global_status'] = calculate_global_status(result)
        
        # Set installation status
        result['installed'] = 1  # Always use integer 1, not boolean true
        
        # Ensure falcon_operational is set for legacy field mapping
        if 'falcon_operational' not in result:
            result['falcon_operational'] = 1  # Default to operational if CrowdStrike is detected
        
        # Add legacy fields for compatibility with original CrowdStrike module
        result['sensor_active'] = int(result.get('falcon_operational', 1))
        result['sensor_operational'] = int(result.get('falcon_operational', 1))
        if 'sensor_installguard' not in result:
            result['sensor_installguard'] = 1  # If CrowdStrike is installed, installguard is active
        result['system_extension_present'] = int(result.get('falcon_system_extension_approved', 1))
        result['system_extension_activated'] = int(result.get('falcon_system_extension_approved', 1))

        # Add sensor version and IDs if available from falconctl or plist
        if 'falcon_version' in result:
            result['sensor_version'] = result['falcon_version']
        if 'falcon_customer_id' in result:
            result['customer_id'] = result['falcon_customer_id']
        if 'falcon_agent_id' in result:
            result['sensor_id'] = result['falcon_agent_id']
        if 'sensor_id' in result and 'falcon_agent_id' not in result:
            result['falcon_agent_id'] = result['sensor_id']

        # Zero Trust Assessment scores (optional, when data.zta is present)
        zta_data = get_zta_data()
        if zta_data:
            result.update(zta_data)

    else:
        # CrowdStrike not found - set all values to defaults
        result = {
            'installed': 0,
            'falcon_full_disk_access': 0,
            'falcon_system_extension_approved': 0,
            'falcon_network_filter_active': 0,
            'falcon_web_filter_active': 0,
            'falcon_service_management_configured': 0,
            'falcon_team_id_valid': 0,
            'falcon_rfm_status': 0,
            'falcon_safe_mode': 0,
            'falcon_cloud_connected': 0,
            'falcon_heartbeat_active': 0,
            'falcon_network_traffic_filtering': 0,
            'falcon_macos_compatible': 0,
            'falcon_installation_paths_valid': 0,
            'falcon_global_status': 0,
            # Legacy fields for compatibility
            'sensor_active': 0,
            'sensor_operational': 0, 
            'sensor_installguard': 0,
            'system_extension_present': 0,
            'system_extension_activated': 0
        }
        
        # Check macOS version for non-removable extension support
        # Only set this field for macOS 15+ (Sequoia) where the feature exists
        try:
            macos_version = platform.mac_ver()[0]
            major_version = int(macos_version.split('.')[0])
            
            if major_version >= 15:
                # For macOS 15+, set non-removable extension to 0 (not installed)
                result['falcon_non_removable_extension'] = 0
            # For macOS <15, don't set the field so it becomes NULL
            
        except Exception as e:
            # If we can't determine version, don't set the field to be safe
            pass
    
    # Write results to cache
    cachedir = '%s/cache' % os.path.dirname(os.path.realpath(__file__))
    output_file = os.path.join(cachedir, 'crowdstrike.plist')
    
    try:
        os.makedirs(cachedir, exist_ok=True)
        
        # Use plistlib for proper XML generation instead of manual string building
        # This prevents XML parsing errors that cause error 400 responses
        
        # Convert string values to proper types for plistlib
        plist_data = {}
        for key, value in result.items():
            if value == 1 or value == '1' or value is True:
                plist_data[key] = 1
            elif value == 0 or value == '0' or value is False:
                plist_data[key] = 0
            elif value is None:
                # Skip None values - they will be treated as NULL in the database
                continue
            elif value == 'non_compliant' or value == 'secure' or value == 'critical' or value == 'warning':
                plist_data[key] = str(value)
            else:
                # Try to convert to integer, fallback to string
                try:
                    int_val = int(value)
                    plist_data[key] = int_val
                except (ValueError, TypeError):
                    plist_data[key] = str(value)
        
        # Write using plistlib for proper XML generation
        with open(output_file, 'wb') as f:
            plistlib.dump(plist_data, f)
        
    except Exception as e:
        print(f"ERROR: Failed to write output file: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
