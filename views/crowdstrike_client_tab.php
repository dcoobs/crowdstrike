<div id="crowdstrike-tab"></div>
<div id="lister" style="font-size: large; float: right;">
    <a href="/show/listing/crowdstrike/crowdstrike" title="List">
        <i class="btn btn-default tab-btn fa fa-list-alt"></i>
    </a>
</div>
<div id="report_btn" style="font-size: large; float: right;">
    <a href="/show/report/crowdstrike/crowdstrike" title="Report">
        <i class="btn btn-default tab-btn fa fa-bar-chart-o"></i>
    </a>
</div>
<h2><i class="fa fa-shield"></i> <span data-i18n="crowdstrike.title"></span> <span id="crowdstrike_view_in"></span></h2>

<div id="crowdstrike-msg" class="text-center">Loading CrowdStrike data...</div>

<table id="crowdstrike-tab-table" style="max-width:750px; display: none;"><tbody></tbody></table>

<script>
$(document).on('appReady', function(){
    function escapeHtml(str) {
        if (str == null || str === undefined) return '';
        return $('<div>').text(String(str)).html();
    }
    // CS flags are tri-state: 1 / 0 / 2 (unknown) or null. Do not use JS truthiness (2 is truthy).
    function csFlagState(val) {
        if (val === true || val === 'True' || val === 'true') return 1;
        if (val === false || val === 'False' || val === 'false') return 0;
        if (val === null || val === undefined || val === '') return null;
        var n = parseInt(val, 10);
        if (n === 1) return 1;
        if (n === 0) return 0;
        return null; // 2 and anything else = unknown
    }
    function showCsUnknownBadge() {
        $('#crowdstrike-cnt')
            .text('?')
            .removeClass('alert-success alert-warning alert-danger alert-info')
            .addClass('alert-warning')
            .removeAttr('data-mr-badge-pending data-mr-badge-from-tab')
            
            .css('display', '');
    }
    function csFlagLabel(val, opts) {
        opts = opts || {};
        var state = csFlagState(val);
        var yesClass = opts.yesClass || 'label-success';
        var noClass = opts.noClass || 'label-danger';
        var yesText = opts.yesText || 'Yes';
        var noText = opts.noText || 'No';
        if (state === 1) {
            return '<span class="label ' + yesClass + '">' + escapeHtml(yesText) + '</span>';
        }
        if (state === 0) {
            return '<span class="label ' + noClass + '">' + escapeHtml(noText) + '</span>';
        }
        return '<span class="label label-warning">Unknown</span>';
    }
    function csFlagRow(i18nKey, fallbackTitle, val, opts) {
        return '<tr><th data-i18n="' + escapeHtml(i18nKey) + '">' + escapeHtml(fallbackTitle) + '</th><td>' +
            csFlagLabel(val, opts) + '</td></tr>';
    }
    <?php configAppendFile(__DIR__ . '/../config.php'); ?>
    var crowdstrike_region = "<?php echo addslashes(rtrim(conf('crowdstrike_region', 'falcon'), '/')); ?>" || "falcon";

    // Get the data using standard approach
    $.getJSON(appUrl + '/module/crowdstrike/get_data/' + serialNumber, function(data){
        
        var table = $('#crowdstrike-tab-table');

        if (data && data.error) {
            // Soft failure over HTTP 200 (auth/serial) — show ?, not blank.
            $('#crowdstrike-msg').text(String(data.error));
            table.hide().find('tbody').empty();
            $('#crowdstrike_view_in').empty();
            showCsUnknownBadge();
            return;
        }

        // Check if we have data
        if (data && Object.keys(data).length > 0) {

        // Show-menu + tab: not installed → hide badge and do not render sensor table.
        // Number() matches Bitdefender parseInt — True/'1'/1 → 1; False/'0'/0 → 0.
        var csInstalled = Number(data.installed) === 1 || data.installed === true
            || data.installed === 'True' || data.installed === 'true';
        var $csBadge = $('#crowdstrike-cnt')
            .removeClass('alert-success alert-warning alert-danger alert-info')
            .removeAttr('data-mr-badge-pending')
            .attr('data-mr-badge-from-tab', '1');
        if (!csInstalled) {
            $csBadge.empty().hide();
            $('#crowdstrike-msg').text(i18n.t('no_data'));
            table.hide().find('tbody').empty();
            $('#crowdstrike_view_in').empty();
            return;
        }
        var csGlobal = data.falcon_global_status;
        var csGlobalN = (csGlobal === true || csGlobal === 'True' || csGlobal === 'true') ? 1
            : (csGlobal === false || csGlobal === 'False' || csGlobal === 'false') ? 0
            : parseInt(csGlobal, 10);
        if (csGlobal === null || csGlobal === undefined || csGlobal === '' || isNaN(csGlobalN)) {
            $csBadge.text('?').addClass('alert-warning').css('display', '');
        } else if (csGlobalN === 1) {
            $csBadge.text('OK').addClass('alert-success').css('display', '');
        } else if (csGlobalN === 0) {
            $csBadge.text('!').addClass('alert-danger').css('display', '');
        } else {
            $csBadge.text('?').addClass('alert-warning').css('display', '');
        }

        // View in Falcon button — build via DOM; only allow hex sensor IDs in the path.
        var agentId = data.sensor_id || data.falcon_agent_id;
        var region = String(crowdstrike_region || 'falcon').replace(/[^a-zA-Z0-9.-]/g, '') || 'falcon';
        var agentIdForUrl = agentId ? String(agentId).toLowerCase().replace(/-/g, '') : '';
        if (agentIdForUrl && /^[0-9a-f]{16,64}$/.test(agentIdForUrl)) {
            var falconUrl = 'https://' + region + '.crowdstrike.com/host-management/hosts/' + encodeURIComponent(agentIdForUrl);
            var viewInText = (typeof i18n !== 'undefined' ? i18n.t('crowdstrike.view_in_falcon') : 'View in Falcon');
            $('#crowdstrike_view_in').empty().append(
                $('<a>')
                    .addClass('btn btn-default btn-xs')
                    .attr({ href: falconUrl, target: '_blank', rel: 'noopener', title: viewInText })
                    .append($('<i>').addClass('fa fa-external-link'), ' ', document.createTextNode(viewInText))
            );
        } else {
            $('#crowdstrike_view_in').empty();
        }

            // Hide loading message and show table
            $('#crowdstrike-msg').text('');
            $('#crowdstrike-tab-table').show();
            
            // Generate rows from data
            var rows = '';
            
            // Global Status — same 0/1/? mapping as the Show badge (not raw truthiness).
            var globalLabel;
            if (csGlobal === null || csGlobal === undefined || csGlobal === '' || isNaN(csGlobalN)) {
                globalLabel = '<span class="label label-warning">Unknown</span>';
            } else if (csGlobalN === 1) {
                globalLabel = '<span class="label label-success">OK</span>';
            } else if (csGlobalN === 0) {
                globalLabel = '<span class="label label-danger">Issues</span>';
            } else {
                globalLabel = '<span class="label label-warning">Unknown</span>';
            }
            rows += '<tr><th data-i18n="crowdstrike.global_status">Global Status</th><td>' + globalLabel + '</td></tr>';
            
            rows += csFlagRow('crowdstrike.sensor_active', 'Sensor Active', data.sensor_active);
            rows += csFlagRow('crowdstrike.cloud_connected', 'Cloud Connected', data.falcon_cloud_connected);
            rows += csFlagRow('crowdstrike.heartbeat_active', 'Heartbeat Active', data.falcon_heartbeat_active);
            // RFM / Safe Mode: Yes is the bad/warning state.
            rows += csFlagRow('crowdstrike.rfm_status', 'RFM Status', data.falcon_rfm_status, {
                yesClass: 'label-danger', noClass: 'label-success', yesText: 'Yes (RFM Mode)'
            });
            rows += csFlagRow('crowdstrike.safe_mode', 'Safe Mode', data.falcon_safe_mode, {
                yesClass: 'label-warning', noClass: 'label-success'
            });
            rows += csFlagRow('crowdstrike.system_extension_present', 'System Extension Present', data.system_extension_present);
            rows += csFlagRow('crowdstrike.system_extension_activated', 'System Extension Activated', data.system_extension_activated);
            rows += csFlagRow('crowdstrike.service_management', 'Service Management', data.falcon_service_management_configured, {
                yesText: 'Configured', noText: 'Not Configured'
            });
            rows += csFlagRow('crowdstrike.network_filter_active', 'Network Filter Active', data.falcon_network_filter_active);
            rows += csFlagRow('crowdstrike.web_filter_active', 'Web Filter Active', data.falcon_web_filter_active);
            rows += csFlagRow('crowdstrike.sensor_installguard', 'Uninstall Protection', data.sensor_installguard);
            rows += csFlagRow('crowdstrike.installation_paths_valid', 'Installation Paths Valid', data.falcon_installation_paths_valid);
            rows += csFlagRow('crowdstrike.macos_compatible', 'macOS Compatible', data.falcon_macos_compatible);
            rows += csFlagRow('crowdstrike.network_traffic_filtering', 'Network Traffic Filtering', data.falcon_network_traffic_filtering);
            rows += csFlagRow('crowdstrike.non_removable_extension', 'Non-Removable Extension', data.falcon_non_removable_extension);
            rows += csFlagRow('crowdstrike.system_extension_approved', 'System Extension Approved', data.falcon_system_extension_approved);
            rows += csFlagRow('crowdstrike.full_disk_access', 'Full Disk Access', data.falcon_full_disk_access);
            rows += csFlagRow('crowdstrike.team_id_valid', 'Team ID Valid', data.falcon_team_id_valid);
            
            // Basic sensor information (at the end) - escape to prevent XSS
            var agentId = data.sensor_id || data.falcon_agent_id;
            if (agentId) {
                rows += '<tr><th data-i18n="crowdstrike.sensor_id">Sensor ID</th><td>' + escapeHtml(agentId) + '</td></tr>';
            } else {
                rows += '<tr><th data-i18n="crowdstrike.sensor_id">Sensor ID</th><td><span class="label label-warning">Unknown</span></td></tr>';
            }
            if (data.sensor_version) {
                rows += '<tr><th data-i18n="crowdstrike.sensor_version">Sensor Version</th><td>' + escapeHtml(data.sensor_version) + '</td></tr>';
            } else {
                rows += '<tr><th data-i18n="crowdstrike.sensor_version">Sensor Version</th><td><span class="label label-warning">Unknown</span></td></tr>';
            }
            if (data.customer_id) {
                rows += '<tr><th data-i18n="crowdstrike.customer_id">Customer ID</th><td>' + escapeHtml(data.customer_id) + '</td></tr>';
            } else {
                rows += '<tr><th data-i18n="crowdstrike.customer_id">Customer ID</th><td><span class="label label-warning">Unknown</span></td></tr>';
            }

            // ZTA scores (optional, when data.zta is present) - colour by 0-100 band: 80+ success, 50-79 warning, 0-49 danger
            function ztaLabelClass(score) {
                var n = parseInt(score, 10);
                if (isNaN(n)) return 'label-default';
                if (n >= 80) return 'label-success';
                if (n >= 50) return 'label-warning';
                return 'label-danger';
            }
            function ztaScoreCell(score) {
                var s = escapeHtml(String(score));
                return '<span class="label ' + ztaLabelClass(score) + '">' + s + '</span>';
            }
            if (data.overall_zta_score !== undefined && data.overall_zta_score !== null) {
                rows += '<tr><th data-i18n="crowdstrike.overall_zta_score">ZTA Score</th><td>' + ztaScoreCell(data.overall_zta_score) + '</td></tr>';
            }
            if (data.os_zta_score !== undefined && data.os_zta_score !== null) {
                rows += '<tr><th data-i18n="crowdstrike.os_zta_score">ZTA OS Score</th><td>' + ztaScoreCell(data.os_zta_score) + '</td></tr>';
            }
            if (data.sensor_zta_score !== undefined && data.sensor_zta_score !== null) {
                rows += '<tr><th data-i18n="crowdstrike.sensor_zta_score">ZTA Sensor Score</th><td>' + ztaScoreCell(data.sensor_zta_score) + '</td></tr>';
            }

            // Add rows to table
            table.find('tbody').html(rows);
            
        } else {
            // No data available
            $('#crowdstrike-msg').text('No CrowdStrike data available');
            $('#crowdstrike-cnt').empty().hide()
                .removeClass('alert-success alert-warning alert-danger alert-info')
                .removeAttr('data-mr-badge-pending')
                .attr('data-mr-badge-from-tab', '1');
        }
    }).fail(function(jqXHR, textStatus, errorThrown) {
        // Fail ≠ not installed: show ? so transient errors don't wipe a good prefetch.
        $('#crowdstrike-msg').text('Error loading CrowdStrike data: ' + textStatus);
        showCsUnknownBadge();
    });
});
</script>
