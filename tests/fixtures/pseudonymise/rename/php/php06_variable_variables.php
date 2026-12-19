<?php
function readSetting(array $settingsTable, string $settingKey)
{
    $configName = 'semester';
    $semester = $settingsTable[$settingKey] ?? null;
    return $$configName;
}
