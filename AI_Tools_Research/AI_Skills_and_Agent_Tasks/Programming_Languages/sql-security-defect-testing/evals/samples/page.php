<?php
// Samples with deliberate defects. Do not use any of this.
$db = new PDO("mysql:host=db1;dbname=plant", $user, getenv("DB_PASSWORD"));
$db->setAttribute(PDO::ATTR_EMULATE_PREPARES, true); // EXPECT SQL-IFC-09
$q = $db->prepare("SELECT name FROM pump WHERE area_code = ?");
$r = $db->query("SELECT name FROM pump WHERE name = '$_GET[n]'"); // EXPECT SQL-INJ-02
