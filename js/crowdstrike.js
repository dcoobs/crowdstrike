// CrowdStrike JavaScript module loaded

// IMPORTANT: Widget stats count only installed = 1. Tablequery ORs separate
// column searches, so AND crowdstrike.installed = 1 must live in the same
// column search value as the field predicate (see power underpowered filters).

var INSTALLED_AND = ' AND crowdstrike.installed = 1';

// Core filter helpers for 1 / 0 / NULL (+ installed) to match widget buckets
var filter_yes = function(colNumber, d) {
    d.columns[colNumber].search.value = '= 1' + INSTALLED_AND;
    d.search.value = '';
}

var filter_no = function(colNumber, d) {
    d.columns[colNumber].search.value = '= 0' + INSTALLED_AND;
    d.search.value = '';
}

var filter_unknown = function(colNumber, d) {
    d.columns[colNumber].search.value = 'IS NULL' + INSTALLED_AND;
    d.search.value = '';
}

// Legacy unknown bucket used by some older stats (NULL or 2)
var filter_unknown_or_two = function(colNumber, d) {
    // Tablequery has no IS NULL OR = 2 sentinel; approximate with IS NULL + installed.
    // Client script writes NULL for unknown (not 2); = 2 is legacy-only.
    filter_unknown(colNumber, d);
}

// Filters

var sensor_state = function(colNumber, d){
    // inactive: sensor_active = 0 (widget), not != 1 (that pulled in NULL/unknown)
    if(d.search.value.match(/^inactive$/))
    {
        filter_no(colNumber, d);
    }

    if(d.search.value.match(/^active$/))
    {
        filter_yes(colNumber, d);
    }

    if(d.search.value.match(/^sensor_active_unknown$/))
    {
        filter_unknown_or_two(colNumber, d);
    }
}

var protect_state = function(colNumber, d){
    if(d.search.value.match(/^protected$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^notprotected$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^installguard_unknown$/)){
        filter_unknown_or_two(colNumber, d);
    }
}

// Global Status Filter
var global_status_filter = function(colNumber, d){
    if(d.search.value.match(/^global_status_ok$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^global_status_issue$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^global_status_unknown$/)){
        filter_unknown_or_two(colNumber, d);
    }
}

// Full Disk Access Filter
var fda_filter = function(colNumber, d){
    if(d.search.value.match(/^full_disk_access_granted_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^full_disk_access_granted_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^full_disk_access_granted_unknown$/)){
        filter_unknown_or_two(colNumber, d);
    }
}

// System Extension Approved Filter
var sysext_approved_filter = function(colNumber, d){
    if(d.search.value.match(/^system_extension_approved_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^system_extension_approved_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^system_extension_approved_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Network Filter Active Filter
var network_filter_filter = function(colNumber, d){
    if(d.search.value.match(/^network_filter_active_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^network_filter_active_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^network_filter_active_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Web Filter Active Filter
var web_filter_filter = function(colNumber, d){
    if(d.search.value.match(/^web_filter_active_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^web_filter_active_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^web_filter_active_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Team ID Valid Filter
var team_id_filter = function(colNumber, d){
    if(d.search.value.match(/^team_id_valid_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^team_id_valid_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^team_id_valid_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Cloud Connected Filter
var cloud_filter = function(colNumber, d){
    if(d.search.value.match(/^cloud_connected_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^cloud_connected_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^cloud_connected_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Heartbeat Active Filter
var heartbeat_filter = function(colNumber, d){
    if(d.search.value.match(/^heartbeat_active_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^heartbeat_active_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^heartbeat_active_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// RFM Status Filter
var rfm_status_filter = function(colNumber, d){
    if(d.search.value.match(/^rfm_status_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^rfm_status_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^rfm_status_unknown$/)){
        filter_unknown_or_two(colNumber, d);
    }
}

// Safe Mode Filter
var safe_mode_filter = function(colNumber, d){
    if(d.search.value.match(/^safe_mode_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^safe_mode_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^safe_mode_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Installation Paths Valid Filter
var installation_paths_filter = function(colNumber, d){
    if(d.search.value.match(/^installation_paths_valid_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^installation_paths_valid_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^installation_paths_valid_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// macOS Compatible Filter
var macos_compatible_filter = function(colNumber, d){
    if(d.search.value.match(/^macos_compatible_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^macos_compatible_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^macos_compatible_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Network Traffic Filtering Filter
var network_traffic_filter = function(colNumber, d){
    if(d.search.value.match(/^network_traffic_filtering_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^network_traffic_filtering_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^network_traffic_filtering_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Non Removable Extension Filter (widget also limits to macOS 15+)
var non_removable_filter = function(colNumber, d){
    var os15 = ' AND machine.os_version >= 15';
    if(d.search.value.match(/^non_removable_extension_yes$/)){
        d.columns[colNumber].search.value = '= 1' + INSTALLED_AND + os15;
        d.search.value = '';
    }
    if(d.search.value.match(/^non_removable_extension_no$/)){
        d.columns[colNumber].search.value = '= 0' + INSTALLED_AND + os15;
        d.search.value = '';
    }
    if(d.search.value.match(/^non_removable_extension_unknown$/)){
        d.columns[colNumber].search.value = 'IS NULL' + INSTALLED_AND + os15;
        d.search.value = '';
    }
}

// Installed Filter (no extra installed AND)
var installed_filter = function(colNumber, d){
    if(d.search.value.match(/^installed_yes$/)){
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    if(d.search.value.match(/^installed_no$/)){
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    if(d.search.value.match(/^installed_unknown$/)){
        d.columns[colNumber].search.value = 'IS NULL';
        d.search.value = '';
    }
}

// ZTA Risk band filter: 80-100 low, 60-79 medium, 40-59 high, 0-39 critical
// Also exact score from bargraph click: zta_score_<number> -> overall_zta_score = number
// Server (Tablequery) expects "BETWEEN n AND n" for ranges, "= n" for exact
var zta_band_filter = function(colNumber, d){
    var m;
    if((m = d.search.value.match(/^zta_score_(\d+)$/))){
        d.columns[colNumber].search.value = '= ' + m[1];
        d.search.value = '';
    }
    if(d.search.value.match(/^zta_low$/)){
        d.columns[colNumber].search.value = 'BETWEEN 80 AND 100';
        d.search.value = '';
    }
    if(d.search.value.match(/^zta_medium$/)){
        d.columns[colNumber].search.value = 'BETWEEN 60 AND 79';
        d.search.value = '';
    }
    if(d.search.value.match(/^zta_high$/)){
        d.columns[colNumber].search.value = 'BETWEEN 40 AND 59';
        d.search.value = '';
    }
    if(d.search.value.match(/^zta_critical$/)){
        d.columns[colNumber].search.value = 'BETWEEN 0 AND 39';
        d.search.value = '';
    }
}

// Service Management Filter
var service_management_filter = function(colNumber, d){
    if(d.search.value.match(/^service_management_yes$/)){
        filter_yes(colNumber, d);
    }
    if(d.search.value.match(/^service_management_no$/)){
        filter_no(colNumber, d);
    }
    if(d.search.value.match(/^service_management_unknown$/)){
        filter_unknown(colNumber, d);
    }
}

// Filters for System Extension widget deep links
// Column searches are OR'd — put AND extras in one column search value.
// Use AND (not &&); Tablequery only splits on AND.
var sysext_filter = function(colNumber, d){
    if(d.search.value.match(/^sysext_activated$/)){
        d.columns[colNumber].search.value = '= 1' + INSTALLED_AND;
        d.search.value = '';
    }
    if(d.search.value.match(/^sysext_present$/)){
        // present but not activated
        d.columns[colNumber].search.value = '= 1 AND crowdstrike.system_extension_activated = 0' + INSTALLED_AND;
        d.search.value = '';
    }
    if(d.search.value.match(/^sysext_absent$/)){
        d.columns[colNumber].search.value = '= 0' + INSTALLED_AND;
        d.search.value = '';
    }
}

// discrepancy filter removed (feature deprecated)

// Custom formatters for special fields

// Format RFM Status: Yes (RFM Mode) = danger, No = success
var formatCrowdstrikeRFMStatus = function(col, row) {
    var cell = $('td:eq('+col+')', row),
        value = cell.text().trim();
    
    switch (value) {
        case '1':
            value = '<span class="label label-danger">Yes (RFM Mode)</span>';
            break;
        case '0':
            value = '<span class="label label-success">No</span>';
            break;
        default:
            value = '<span class="label label-warning">Unknown</span>';
    }
    
    cell.html(value);
}

// Format Safe Mode: Yes = warning, No = success
var formatCrowdstrikeSafeMode = function(col, row) {
    var cell = $('td:eq('+col+')', row),
        value = cell.text().trim();
    
    switch (value) {
        case '1':
            value = '<span class="label label-warning">Yes</span>';
            break;
        case '0':
            value = '<span class="label label-success">No</span>';
            break;
        default:
            value = '<span class="label label-warning">Unknown</span>';
    }
    
    cell.html(value);
}

// Format Global Status: 1 = OK (success), 0 = Issues (danger), NULL = Unknown (warning)
var formatCrowdstrikeGlobalStatus = function(col, row) {
    var cell = $('td:eq('+col+')', row),
        value = cell.text().trim();
    
    switch (value) {
        case '1':
            value = '<span class="label label-success">OK</span>';
            break;
        case '0':
            value = '<span class="label label-danger">Issues</span>';
            break;
        default:
            value = '<span class="label label-warning">Unknown</span>';
    }
    
    cell.html(value);
}

// Format Boolean fields with success/danger classes: 1 = Yes (success), 0 = No (danger), NULL = Unknown (warning)
var formatCrowdstrikeBoolean = function(col, row) {
    var cell = $('td:eq('+col+')', row),
        value = cell.text().trim();
    
    switch (value) {
        case '1':
            value = '<span class="label label-success">Yes</span>';
            break;
        case '0':
            value = '<span class="label label-danger">No</span>';
            break;
        default:
            value = '<span class="label label-warning">Unknown</span>';
    }
    
    cell.html(value);
}

// Format ZTA score with colour: 80+ success, 50-79 warning, 0-49 danger, empty default
var formatCrowdstrikeZtaScore = function(col, row) {
    var cell = $('td:eq('+col+')', row),
        value = cell.text().trim();
    var n = parseInt(value, 10);
    var labelClass = 'label-default';
    if (!isNaN(n)) {
        if (n >= 80) labelClass = 'label-success';
        else if (n >= 50) labelClass = 'label-warning';
        else labelClass = 'label-danger';
    }
    cell.html(value ? '<span class="label ' + labelClass + '">' + value + '</span>' : '');
};

// Make sure functions are in global scope
window.formatCrowdstrikeRFMStatus = formatCrowdstrikeRFMStatus;
window.formatCrowdstrikeSafeMode = formatCrowdstrikeSafeMode;
window.formatCrowdstrikeGlobalStatus = formatCrowdstrikeGlobalStatus;
window.formatCrowdstrikeBoolean = formatCrowdstrikeBoolean;
window.formatCrowdstrikeZtaScore = formatCrowdstrikeZtaScore;

// Export filter functions to global scope
window.service_management_filter = service_management_filter;
window.global_status_filter = global_status_filter;
window.fda_filter = fda_filter;
window.rfm_status_filter = rfm_status_filter;
window.sysext_approved_filter = sysext_approved_filter;
window.network_filter_filter = network_filter_filter;
window.web_filter_filter = web_filter_filter;
window.team_id_filter = team_id_filter;
window.cloud_filter = cloud_filter;
window.heartbeat_filter = heartbeat_filter;
window.non_removable_filter = non_removable_filter;
window.installation_paths_filter = installation_paths_filter;
window.macos_compatible_filter = macos_compatible_filter;
window.network_traffic_filter = network_traffic_filter;
window.installed_filter = installed_filter;
window.zta_band_filter = zta_band_filter;
window.protect_state = protect_state;
window.sensor_state = sensor_state;
window.safe_mode_filter = safe_mode_filter;
window.sysext_filter = sysext_filter;

// Apply ZTA widget deep link: when listing loads with #zta_low etc. or #zta_score_85, set search so filter runs
$(document).on('appReady', function() {
    var hash = window.location.hash.substring(1);
    try { hash = decodeURIComponent(hash); } catch (e) {}
    var ztaBands = ['zta_low', 'zta_medium', 'zta_high', 'zta_critical'];
    var isZtaScore = hash && /^zta_score_\d+$/.test(hash);
    if (hash && (ztaBands.indexOf(hash) !== -1 || isZtaScore)) {
        setTimeout(function() {
            var searchInput = $('.dataTables_filter input');
            if (searchInput.length) {
                searchInput.val(hash);
                searchInput.trigger('keyup');
            }
        }, 400);
    }
});

$(document).ready(function() {
    // Formatter functions are ready
});
