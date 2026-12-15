<?php

/** @var \Illuminate\Database\Eloquent\Factory $factory */
$factory->define(Crowdstrike_model::class, function (Faker\Generator $faker) {
    $installed = $faker->boolean(75);

    return [
        'sensor_id' => $installed ? strtoupper($faker->bothify('????????????????')) : null,
        'sensor_version' => $installed ? $faker->numerify('7.##.#####') : null,
        'customer_id' => $installed ? strtoupper($faker->bothify('????????-????-????-????-????????????')) : null,
        'sensor_operational' => $installed ? ($faker->boolean(90) ? 'True' : 'False') : 'False',
        'sensor_installguard' => $installed ? ($faker->boolean(80) ? 'True' : 'False') : 'False',
        'sensor_active' => $installed ? ($faker->boolean(85) ? 'True' : 'False') : 'False',
        'system_extension_present' => $installed ? 'True' : 'False',
        'system_extension_activated' => $installed ? ($faker->boolean(90) ? 'True' : 'False') : 'False',
        'installed' => $installed ? 'True' : 'False',
        'falcon_full_disk_access' => $installed ? ($faker->boolean(85) ? 'True' : 'False') : 'False',
        'falcon_system_extension_approved' => $installed ? ($faker->boolean(90) ? 'True' : 'False') : 'False',
        'falcon_network_filter_active' => $installed ? ($faker->boolean(80) ? 'True' : 'False') : 'False',
        'falcon_web_filter_active' => $installed ? ($faker->boolean(70) ? 'True' : 'False') : 'False',
        'falcon_service_management_configured' => $installed ? ($faker->boolean(80) ? 'True' : 'False') : 'False',
        'falcon_team_id_valid' => $installed ? 'True' : 'False',
        'falcon_non_removable_extension' => $installed ? ($faker->boolean(60) ? 'True' : 'False') : 'False',
        'falcon_rfm_status' => $installed ? ($faker->boolean(10) ? 'True' : 'False') : 'False',
        'falcon_safe_mode' => 'False',
        'falcon_cloud_connected' => $installed ? ($faker->boolean(90) ? 'True' : 'False') : 'False',
        'falcon_heartbeat_active' => $installed ? ($faker->boolean(90) ? 'True' : 'False') : 'False',
        'falcon_network_traffic_filtering' => $installed ? ($faker->boolean(80) ? 'True' : 'False') : 'False',
        'falcon_macos_compatible' => $installed ? 'True' : 'False',
        'falcon_installation_paths_valid' => $installed ? 'True' : 'False',
        'falcon_global_status' => $installed
            ? $faker->randomElement(['OK', 'OK', 'OK', 'Warning', 'Error'])
            : 'Not Installed',
        'overall_zta_score' => $installed ? $faker->numberBetween(40, 100) : null,
        'os_zta_score' => $installed ? $faker->numberBetween(40, 100) : null,
        'sensor_zta_score' => $installed ? $faker->numberBetween(40, 100) : null,
    ];
});
