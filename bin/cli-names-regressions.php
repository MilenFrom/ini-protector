<?php
/**
 * Both command names work, and only the old one warns. Run with `wp eval-file` on a disposable
 * test installation (plugin active).
 */
$run = static function ( string $command ) {
	return WP_CLI::runcommand( $command, array( 'launch' => true, 'return' => 'all', 'exit_error' => false ) );
};
$check = static function ( $condition, string $message ) {
	if ( ! $condition ) {
		throw new RuntimeException( $message );
	}
	echo "PASS: $message\n";
};

$commands = array( 'integrity', 'integrity scan', 'integrity baseline', 'integrity status', 'integrity list', '2fa', '2fa status', '2fa reset', '2fa codes', 'asset-salt', 'asset-salt rotate', 'asset-salt show', 'settings', 'settings export', 'settings import', 'settings undo' );
foreach ( $commands as $command ) {
	foreach ( array( 'inipr', 'secwp' ) as $name ) {
		$check( 0 === $run( "cli has-command '$name $command'" )->return_code, "wp $name $command exists" );
	}
}
foreach ( array( 'asset-salt show', 'settings export', 'integrity status', '2fa status' ) as $command ) {
	$new = $run( "inipr $command" );
	$old = $run( "secwp $command" );
	$time = '/"exported_at": "[^"]+"/';
	$check( $new->return_code === $old->return_code && preg_replace( $time, '', $new->stdout ) === preg_replace( $time, '', $old->stdout ), "wp secwp $command: same output and exit code" );
	$check( false === strpos( $new->stderr, 'wp inipr' ), "wp inipr $command: no warning" );
	$check( 1 === substr_count( $old->stderr, 'wp inipr' ) && false !== strpos( $old->stderr, '2.0' ), "wp secwp $command: one warning, on the error output" );
}
echo "Command name suite completed.\n";
