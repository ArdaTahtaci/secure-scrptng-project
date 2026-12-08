<?php
session_start();
require __DIR__ . '/lib/layout.php';

$page = $_GET['page'] ?? 'home';

render_header($page);
include __DIR__ . '/pages/' . $page . '.php';
render_footer();
