<?php
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Capsule\Manager as Capsule;

class CrowdstrikeZtaScores extends Migration
{
    private $tableName = 'crowdstrike';

    public function up()
    {
        $capsule = new Capsule();
        $schema = $capsule::schema();

        if (! $schema->hasColumn($this->tableName, 'overall_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->integer('overall_zta_score')->nullable();
                $table->index('overall_zta_score');
            });
        }

        if (! $schema->hasColumn($this->tableName, 'os_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->integer('os_zta_score')->nullable();
                $table->index('os_zta_score');
            });
        }

        if (! $schema->hasColumn($this->tableName, 'sensor_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->integer('sensor_zta_score')->nullable();
                $table->index('sensor_zta_score');
            });
        }
    }

    public function down()
    {
        $capsule = new Capsule();
        $schema = $capsule::schema();

        if ($schema->hasColumn($this->tableName, 'overall_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->dropColumn('overall_zta_score');
            });
        }
        if ($schema->hasColumn($this->tableName, 'os_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->dropColumn('os_zta_score');
            });
        }
        if ($schema->hasColumn($this->tableName, 'sensor_zta_score')) {
            $schema->table($this->tableName, function (Blueprint $table) {
                $table->dropColumn('sensor_zta_score');
            });
        }
    }
}
