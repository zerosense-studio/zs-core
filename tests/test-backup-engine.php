<?php
/**
 * Unit & integration tests for the Fleet Backup Engine module (`modules/backup.php`)
 * and `update-engine.php` backup hooks (`mode: "backup"` & `backup_first: true`).
 *
 * Covers:
 *  - Exclusions, outside-webroot guard, negative mtime clamping, chain depth cap & skipped-dir deletion guard
 *  - Checked gzip stream (`deflate_init` + `fflush` + disk-size check)
 *  - Tar packing (LongLink >100B, tiny trailing part retained, oversized single file split <= target)
 *  - Stubbed `$wpdb` dump: `%` survival, `DEFAULT_GENERATED` preserved + composite PK safe,
 *    `VIRTUAL GENERATED` excluded, `BIT` via `CAST(... AS UNSIGNED)` -> decimal, `NULL`, `VARBINARY`, `SQL_MODE`/`TIME_ZONE`
 *    emitted & original session `time_zone` restored, prefix filter, mid-table `last_error` & `CONNECTION_ID` abort
 *  - End-to-end `zs_fleet_bk_run('db', 'manual')` success flow with stubbed HTTP transport
 *    (start -> presign -> PUT -> complete -> summary & last-run option saved)
 *  - `mode: "backup"` & `backup_first` validation and abort gate.
 */

define( 'ABSPATH', sys_get_temp_dir() . '/zs-bk-fake-wp-' . getmypid() . '/' );
define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
define( 'ZS_FLEET_BK_FORCE_WP_HTTP', true );

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public $message;
		public $data;
		public function __construct( $code = '', $message = '', $data = null ) {
			$this->code    = $code;
			$this->message = $message;
			$this->data    = $data;
		}
		public function get_error_code() {
			return $this->code;
		}
		public function get_error_message() {
			return $this->message;
		}
		public function get_error_data() {
			return $this->data;
		}
	}
}
function add_action() {}
function add_filter() {}
function apply_filters( $tag, $value ) {
	return $value;
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function home_url( $path = '' ) {
	return 'https://example.test' . $path;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function wp_json_encode( $data, $flags = 0 ) {
	return json_encode( $data, $flags );
}
function get_plugins() {
	return array();
}

$GLOBALS['zs_test_options']   = array();
$GLOBALS['zs_test_http_log']  = array();
$GLOBALS['zs_test_put_store'] = array();

function get_option( $k, $default = false ) {
	return array_key_exists( $k, $GLOBALS['zs_test_options'] ) ? $GLOBALS['zs_test_options'][ $k ] : $default;
}
function update_option( $k, $v, $autoload = false ) {
	$GLOBALS['zs_test_options'][ $k ] = $v;
	return true;
}
function wp_remote_post( $url, $args = array() ) {
	$body = json_decode( (string) ( $args['body'] ?? '{}' ), true );
	$path = parse_url( $url, PHP_URL_PATH );
	$GLOBALS['zs_test_http_log'][] = array( 'POST', $path, $body );
	if ( $path === '/v1/backup/start' ) {
		return array(
			'response' => array( 'code' => 200 ),
			'body'     => json_encode( array( 'ok' => true, 'run_id' => 77, 'max_part_bytes' => 16777216, 'max_parts' => 500 ) ),
		);
	}
	if ( $path === '/v1/backup/presign' ) {
		$key = 'backups/example.test/' . $body['run_id'] . '/' . $body['part'];
		return array(
			'response' => array( 'code' => 200 ),
			'body'     => json_encode( array(
				'ok'         => true,
				'object_key' => $key,
				'url'        => 'https://s3.stub/' . $key,
				'headers'    => array( 'Content-Length' => (string) $body['bytes'], 'x-amz-content-sha256' => $body['sha256'] ),
			) ),
		);
	}
	if ( $path === '/v1/backup/complete' ) {
		$total = 0;
		foreach ( $GLOBALS['zs_test_put_store'] as $blob ) {
			$total += strlen( $blob );
		}
		return array(
			'response' => array( 'code' => 200 ),
			'body'     => json_encode( array(
				'ok'            => true,
				'status'        => 'verified',
				'bytes'         => $total,
				'objects_count' => count( $GLOBALS['zs_test_put_store'] ),
				'verified_at'   => '2026-12-30T11:00:00Z',
			) ),
		);
	}
	return array( 'response' => array( 'code' => 404 ), 'body' => '{}' );
}
function wp_remote_request( $url, $args = array() ) {
	$path = parse_url( $url, PHP_URL_PATH );
	$blob = (string) ( $args['body'] ?? '' );
	$GLOBALS['zs_test_put_store'][ $path ] = $blob;
	$GLOBALS['zs_test_http_log'][]         = array( 'PUT', $path, strlen( $blob ) );
	return array( 'response' => array( 'code' => 200 ), 'body' => '' );
}
function wp_remote_retrieve_response_code( $resp ) {
	return (int) ( $resp['response']['code'] ?? 0 );
}
function wp_remote_retrieve_body( $resp ) {
	return (string) ( $resp['body'] ?? '' );
}

define( 'ZS_FLEET_UE_SITE_TOKEN', 'TEST_SITE_TOKEN' );
define( 'ZS_FLEET_BACKUP_PUBKEYS', 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p' );

require __DIR__ . '/../modules/backup-age.php';
require __DIR__ . '/../modules/backup.php';
require __DIR__ . '/../modules/update-engine.php';

$tests = 0;
$fails = 0;
function check( $cond, $msg ) {
	global $tests, $fails;
	$tests++;
	if ( ! $cond ) {
		$fails++;
		echo "FAIL: $msg\n";
	} else {
		echo "ok:   $msg\n";
	}
}

/* ── Exclusions, outside webroot & tar bounds ───────────────────────────── */
check( zs_fleet_bk_should_exclude( 'wp-config.php' ) === false, 'includes wp-config.php' );
check( zs_fleet_bk_should_exclude( 'wp-content/uploads/2026/photo.jpg' ) === false, 'includes wp-content/uploads' );
check( zs_fleet_bk_should_exclude( 'wp-admin/index.php' ) === true, 'excludes wp-admin/' );
check( zs_fleet_bk_should_exclude( 'wp-content/cache/page.html' ) === true, 'excludes wp-content/cache/' );
check( zs_fleet_bk_should_exclude( 'wp-content/zs-fleet-stash/old/a.php' ) === true, 'excludes engine stash' );
check( zs_fleet_bk_should_exclude( 'wp-content/ai1wm-backups/site.wpress' ) === true, 'excludes ai1wm backups' );
check( zs_fleet_bk_is_outside_webroot( '/tmp/zs-bk', '/var/www/wp', '/var/www/wp/wp-content', '/var/www' ) === true, 'allows /tmp outside webroot' );
check( zs_fleet_bk_is_outside_webroot( '/var/www/sub', '/var/www/wp', '/var/www/wp/wp-content', '/var/www' ) === false, 'rejects dir under DOCUMENT_ROOT' );
check( strlen( zs_fleet_bk_tar_header_blocks( 'wp-content/a.txt', 10, -500 ) ) === 512, 'negative mtime clamps cleanly to valid 512-byte ustar header' );

/* ── Generational diff: chain depth cap & skipped-dir deletion guard ────── */
$cur = array(
	'wp-config.php'            => array( 100, 1000 ),
	'wp-content/uploads/a.jpg' => array( 500, 1000 ),
	'wp-content/uploads/b.jpg' => array( 600, 2000 ),
);
$prev_state = array(
	'generation_id' => 'gen-2026-W53',
	'chain_depth'   => 2,
	'snapshot_id'   => 'bk-20261229-01',
	'files'         => array(
		'wp-config.php'                    => array( 100, 1000 ),
		'wp-content/uploads/a.jpg'         => array( 500, 900 ),
		'wp-content/uploads/old.jpg'       => array( 200, 800 ),
		'wp-content/locked/secret.jpg'     => array( 300, 800 ),
	),
);
$d_inc = zs_fleet_bk_compute_file_diff( $cur, $prev_state, 'gen-2026-W53', array( 'wp-content/locked' ) );
check(
	$d_inc['mode'] === 'incremental'
	&& $d_inc['chain_depth'] === 3
	&& $d_inc['changed'] === array( 'wp-content/uploads/a.jpg', 'wp-content/uploads/b.jpg' )
	&& $d_inc['deleted'] === array( 'wp-content/uploads/old.jpg' ),
	'incremental diff computes changed+deleted and skips false deletions under unreadable dirs'
);

$deep_state = $prev_state;
$deep_state['chain_depth'] = ZS_FLEET_BK_MAX_CHAIN_DEPTH;
$d_reset = zs_fleet_bk_compute_file_diff( $cur, $deep_state, 'gen-2026-W53' );
check( $d_reset['mode'] === 'base' && $d_reset['chain_depth'] === 1, 'chain_depth >= 12 forces fresh base within same week' );

/* ── File scanning errors, LongLink, oversized split & tiny trailing part ─ */
$tmp      = sys_get_temp_dir() . '/zs-bk-engine-test-' . bin2hex( random_bytes( 5 ) );
$site_dir = $tmp . '/site';
$work_dir = $tmp . '/work';
mkdir( $site_dir . '/wp-content/uploads/deep/sub/folder/with/a/really/very/long/nested/path/that/exceeds/one/hundred/bytes', 0700, true );
mkdir( $site_dir . '/wp-content/cache', 0700, true );
mkdir( $work_dir, 0700, true );

// Missing wp-config.php MUST fail scan (never silently produce DB-only "full" backup!)
check( is_wp_error( zs_fleet_bk_scan_files( $site_dir ) ), 'scan_files returns WP_Error when wp-config.php is missing' );

$long_rel = 'wp-content/uploads/deep/sub/folder/with/a/really/very/long/nested/path/that/exceeds/one/hundred/bytes/file.txt';
file_put_contents( $site_dir . '/wp-config.php', "<?php // test config\n" );
file_put_contents( $site_dir . '/' . $long_rel, 'hello-long-path-content-12345' );
file_put_contents( $site_dir . '/wp-content/cache/skip.html', 'cached' );

// Symlinked WP_CONTENT_DIR MUST return WP_Error
$sym_wpc = $tmp . '/sym-wp-content';
symlink( $site_dir . '/wp-content', $sym_wpc );
check( is_wp_error( zs_fleet_bk_scan_files( $site_dir, $sym_wpc ) ), 'scan_files returns WP_Error when WP_CONTENT_DIR is a symlink' );

// Symlinked local wp-config.php MUST fail (never fall back to parent wp-config.php!)
$parent_cfg_dir = $tmp . '/nested-parent';
mkdir( $parent_cfg_dir . '/child/wp-content', 0700, true );
file_put_contents( $parent_cfg_dir . '/wp-config.php', "<?php // parent config\n" );
symlink( $parent_cfg_dir . '/wp-config.php', $parent_cfg_dir . '/child/wp-config.php' );
check( is_wp_error( zs_fleet_bk_scan_files( $parent_cfg_dir . '/child' ) ), 'scan_files rejects symlinked local wp-config.php instead of falling back to parent' );

// Unsearchable 0400 subdirectory MUST emit a warning + skipped_dirs (skip under root/CAP_DAC_OVERRIDE, e.g. release.sh Docker).
$priv_dir = $site_dir . '/wp-content/uploads/priv0400';
mkdir( $priv_dir, 0700, true );
file_put_contents( $priv_dir . '/secret.txt', 'hidden' );
chmod( $priv_dir, 0400 );
clearstatcache( true, $priv_dir );
$is_root = function_exists( 'posix_geteuid' ) && posix_geteuid() === 0;
if ( $is_root || is_executable( $priv_dir ) ) {
	echo "skip: 0400 unsearchable subdirectory check (running as root or filesystem ignores 0400)\n";
} else {
	$scan_0400 = zs_fleet_bk_scan_files( $site_dir );
	check(
		! is_wp_error( $scan_0400 )
		&& ! empty( $scan_0400['warnings'] )
		&& in_array( 'wp-content/uploads/priv0400', $scan_0400['skipped_dirs'], true ),
		'0400 unsearchable subdirectory records warning and skipped_dirs'
	);
}
chmod( $priv_dir, 0700 );
unlink( $priv_dir . '/secret.txt' );
rmdir( $priv_dir );

$scanned = zs_fleet_bk_scan_files( $site_dir );
check( ! is_wp_error( $scanned ) && isset( $scanned['map']['wp-config.php'] ) && isset( $scanned['map'][ $long_rel ] ), 'scan_files succeeds with valid wp-config + wp-content' );

$pub     = ZS_FLEET_BACKUP_PUBKEYS;
$big_rel = 'wp-content/uploads/big.bin';
file_put_contents( $site_dir . '/' . $big_rel, random_bytes( 150000 ) );
$tiny_rel = 'wp-content/uploads/tiny.txt';
file_put_contents( $site_dir . '/' . $tiny_rel, 'z' );
$scanned2 = zs_fleet_bk_scan_files( $site_dir );
$parts2   = zs_fleet_bk_pack_and_encrypt_files( $scanned2['abs'], array( $big_rel, $tiny_rel ), $work_dir, $pub, 60000 );
check( ! is_wp_error( $parts2 ) && count( $parts2 ) >= 4, 'oversized file splits AND tiny trailing file is kept in its own part' );
$all_under = true;
foreach ( is_array( $parts2 ) ? $parts2 : array() as $pp ) {
	if ( $pp['bytes'] > 65000 ) {
		$all_under = false;
	}
}
check( $all_under, 'every split+encrypted part stays strictly under target + age overhead' );

// Target=0 rejected by split_and_encrypt_file
check( is_wp_error( zs_fleet_bk_split_and_encrypt_file( $site_dir . '/wp-config.php', 'x', '.age', $work_dir, $pub, 0 ) ), 'split_and_encrypt_file rejects target_bytes=0' );

// Real age -d + tar -xzf check on checked deflate_init gzip tar
$age_bin    = trim( (string) shell_exec( 'command -v age 2>/dev/null' ) );
$keygen_bin = trim( (string) shell_exec( 'command -v age-keygen 2>/dev/null' ) );
$tar_bin    = trim( (string) shell_exec( 'command -v tar 2>/dev/null' ) );
if ( $age_bin !== '' && $keygen_bin !== '' && $tar_bin !== '' ) {
	$kfile   = $tmp . '/k.txt';
	$help    = (string) shell_exec( escapeshellarg( $keygen_bin ) . ' --help 2>&1' );
	$pq_flag = ( strpos( $help, '-pq=false' ) !== false ) ? ' -pq=false' : '';
	exec( escapeshellarg( $keygen_bin ) . $pq_flag . ' -o ' . escapeshellarg( $kfile ) . ' 2>&1' );
	$pk = trim( (string) shell_exec( escapeshellarg( $keygen_bin ) . ' -y ' . escapeshellarg( $kfile ) ) );
	$w2 = $tmp . '/work2';
	mkdir( $w2, 0700, true );
	$p2      = zs_fleet_bk_pack_and_encrypt_files( $scanned['abs'], array_keys( $scanned['map'] ), $w2, $pk, 1048576 );
	$dec_tgz = $tmp . '/dec.tar.gz';
	$ext_dir = $tmp . '/extracted';
	mkdir( $ext_dir, 0700, true );
	exec( escapeshellarg( $age_bin ) . ' -d -i ' . escapeshellarg( $kfile ) . ' -o ' . escapeshellarg( $dec_tgz ) . ' ' . escapeshellarg( $p2[0]['path'] ) . ' 2>&1', $ao, $arc );
	exec( escapeshellarg( $tar_bin ) . ' -xzf ' . escapeshellarg( $dec_tgz ) . ' -C ' . escapeshellarg( $ext_dir ) . ' 2>&1', $to, $trc );
	check( $arc === 0 && $trc === 0 && @file_get_contents( $ext_dir . '/' . $long_rel ) === 'hello-long-path-content-12345', 'deflate_init gzip tar decrypts and extracts >100B LongLink byte-identical' );
}

/* ── Stubbed $wpdb DB dump tests (DEFAULT_GENERATED, BIT CAST, TZ restore) ─ */
class FakeWpdb {
	public $charset        = 'utf8mb4';
	public $base_prefix    = 'wp_';
	public $prefix         = 'wp_';
	public $last_error     = '';
	public $fail_select    = false;
	public $fail_tx_setup  = false;
	public $conn_calls     = 0;
	public $flip_conn_id   = false;
	public $tz_queries     = array();
	public $select_queries = array();
	private $placeholder   = '{525ee8d9a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a}';

	public function suppress_errors( $s = true ) {
		return false;
	}
	public function esc_like( $t ) {
		return $t;
	}
	public function prepare( $q, ...$args ) {
		return vsprintf( str_replace( '%s', "'%s'", $q ), $args );
	}
	public function _real_escape( $s ) {
		return str_replace( array( "'", '%' ), array( "\\'", $this->placeholder ), $s );
	}
	public function remove_placeholder_escape( $s ) {
		return str_replace( $this->placeholder, '%', $s );
	}
	public function query( $sql ) {
		if ( stripos( $sql, 'time_zone' ) !== false ) {
			$this->tz_queries[] = $sql;
		}
		if ( $this->fail_tx_setup && stripos( $sql, 'START TRANSACTION' ) !== false ) {
			$this->last_error = 'tx setup failed';
			return false;
		}
		return 1;
	}
	public function get_var( $sql ) {
		if ( stripos( $sql, 'CONNECTION_ID' ) !== false ) {
			$this->conn_calls++;
			return ( $this->flip_conn_id && $this->conn_calls > 1 ) ? 999 : 42;
		}
		if ( stripos( $sql, '@@SESSION.time_zone' ) !== false ) {
			return 'Europe/Madrid';
		}
		return null;
	}
	public function get_col( $sql ) {
		return array( 'wp_options', 'wp_events', 'other_app_users' );
	}
	public function get_row( $sql, $out = ARRAY_A ) {
		if ( stripos( $sql, 'SHOW TABLE STATUS' ) === 0 ) {
			return array( 'Engine' => 'InnoDB' );
		}
		if ( stripos( $sql, 'SHOW CREATE TABLE' ) === 0 ) {
			return array( 'tbl', 'CREATE TABLE `tbl` (`id` bigint)' );
		}
		return null;
	}
	public function get_results( $sql, $out = ARRAY_A ) {
		if ( stripos( $sql, 'SHOW COLUMNS FROM `wp_options`' ) === 0 ) {
			return array(
				array( 'Field' => 'id', 'Type' => 'bigint(20)', 'Key' => 'PRI', 'Extra' => 'auto_increment' ),
				array( 'Field' => 'option_name', 'Type' => 'varchar(191)', 'Key' => '', 'Extra' => '' ),
				array( 'Field' => 'option_value', 'Type' => 'longtext', 'Key' => '', 'Extra' => '' ),
				array( 'Field' => 'created_at', 'Type' => 'timestamp', 'Key' => '', 'Extra' => 'DEFAULT_GENERATED' ),
				array( 'Field' => 'flag_bit', 'Type' => 'bit(8)', 'Key' => '', 'Extra' => '' ),
				array( 'Field' => 'raw_blob', 'Type' => 'varbinary(16)', 'Key' => '', 'Extra' => '' ),
				array( 'Field' => 'gen_col', 'Type' => 'varchar(64)', 'Key' => '', 'Extra' => 'VIRTUAL GENERATED' ),
			);
		}
		if ( stripos( $sql, 'SHOW COLUMNS FROM `wp_events`' ) === 0 ) {
			// Composite PK (user_id, created_at) where created_at has DEFAULT_GENERATED!
			return array(
				array( 'Field' => 'user_id', 'Type' => 'bigint(20)', 'Key' => 'PRI', 'Extra' => '' ),
				array( 'Field' => 'created_at', 'Type' => 'timestamp', 'Key' => 'PRI', 'Extra' => 'DEFAULT_GENERATED' ),
			);
		}
		$this->select_queries[] = $sql;
		if ( $this->fail_select ) {
			$this->last_error = 'MySQL server has gone away';
			return array();
		}
		if ( stripos( $sql, 'FROM `wp_events`' ) !== false ) {
			if ( stripos( $sql, 'OFFSET 0' ) !== false ) {
				return array( array( 'user_id' => '10', 'created_at' => '2026-01-01 00:00:00' ) );
			}
			return array();
		}
		if ( stripos( $sql, 'WHERE `id` >' ) !== false ) {
			return array();
		}
		return array(
			array(
				'id'           => '1',
				'option_name'  => 'permalink_structure',
				'option_value' => '/%postname%/',
				'created_at'   => '2026-06-01 12:00:00',
				'flag_bit'     => '48', // CAST(flag_bit AS UNSIGNED) decimal string
				'raw_blob'     => "\xde\xad\xbe\xef",
			),
			array(
				'id'           => '2',
				'option_name'  => 'nullable_opt',
				'option_value' => null,
				'created_at'   => '2026-06-02 12:00:00',
				'flag_bit'     => '0',
				'raw_blob'     => '',
			),
		);
	}
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}
if ( ! defined( 'ARRAY_N' ) ) {
	define( 'ARRAY_N', 'ARRAY_N' );
}

$GLOBALS['wpdb'] = new FakeWpdb();
$db_gz           = $work_dir . '/test-db.sql.gz';
$db_res          = zs_fleet_bk_dump_db( $db_gz );
check( ! is_wp_error( $db_res ) && $db_res['exact_tx'] === true && $db_res['tables'] === 2, 'db dump succeeds with exact_tx=true and filters to wp_ prefix only' );
$sql = gzdecode( file_get_contents( $db_gz ) );
check( strpos( $sql, "SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';" ) !== false && strpos( $sql, "SET TIME_ZONE='+00:00';" ) !== false, 'db dump emits SQL_MODE and TIME_ZONE' );
check( strpos( $sql, "'/%postname%/'" ) !== false && strpos( $sql, '{525ee8' ) === false, 'db dump preserves literal % without placeholder corruption' );
check( strpos( $sql, '`created_at`' ) !== false && strpos( $sql, "'2026-06-01 12:00:00'" ) !== false, 'db dump preserves MySQL 8 DEFAULT_GENERATED columns' );
check( strpos( $sql, 'gen_col' ) === false, 'db dump excludes VIRTUAL GENERATED columns' );
$opt_q = array_values( array_filter( $GLOBALS['wpdb']->select_queries, function ( $q ) { return strpos( $q, '`wp_options`' ) !== false; } ) );
check( ! empty( $opt_q ) && strpos( $opt_q[0], 'CAST(`flag_bit` AS UNSIGNED) AS `flag_bit`' ) !== false, 'db dump selects BIT columns via CAST(... AS UNSIGNED)' );
check( strpos( $sql, ',48,0xdeadbeef)' ) !== false && strpos( $sql, ",NULL,'2026-06-02 12:00:00',0,'')" ) !== false, 'db dump emits validated decimal BIT values (48 and 0)' );
check(
	count( $GLOBALS['wpdb']->tz_queries ) === 2
	&& strpos( $GLOBALS['wpdb']->tz_queries[1], "Europe/Madrid" ) !== false,
	'db dump restores original @@SESSION.time_zone after finishing'
);
$events_q = array_values( array_filter( $GLOBALS['wpdb']->select_queries, function ( $q ) { return strpos( $q, '`wp_events`' ) !== false; } ) );
check( ! empty( $events_q ) && strpos( $events_q[0], 'ORDER BY `user_id` ASC, `created_at` ASC LIMIT' ) !== false, 'composite PK uses ORDER BY all PK columns with OFFSET (never mis-treated as single numeric PK)' );

// Mid-table error, tx setup failure + reconnect abort checks
$GLOBALS['wpdb']              = new FakeWpdb();
$GLOBALS['wpdb']->fail_select = true;
check( is_wp_error( zs_fleet_bk_dump_db( $work_dir . '/fail-db.sql.gz' ) ), 'mid-table $wpdb->last_error aborts DB dump' );

$GLOBALS['wpdb']                = new FakeWpdb();
$GLOBALS['wpdb']->fail_tx_setup = true;
check( is_wp_error( zs_fleet_bk_dump_db( $work_dir . '/fail-tx.sql.gz' ) ), 'failed START TRANSACTION aborts DB dump' );

$GLOBALS['wpdb']               = new FakeWpdb();
$GLOBALS['wpdb']->flip_conn_id = true;
check( is_wp_error( zs_fleet_bk_dump_db( $work_dir . '/reconn-db.sql.gz' ) ), 'CONNECTION_ID change mid-dump aborts DB dump' );

/* ── End-to-end zs_fleet_bk_run('db', 'manual') success path ────────────── */
$GLOBALS['wpdb']              = new FakeWpdb();
$GLOBALS['zs_test_http_log']  = array();
$GLOBALS['zs_test_put_store'] = array();
$run_res                      = zs_fleet_bk_run( 'db', 'manual' );
check( ! is_wp_error( $run_res ) && ! empty( $run_res['ok'] ) && $run_res['run_id'] === 77 && $run_res['objects'] === 2, 'end-to-end zs_fleet_bk_run(db) completes start->presign->PUT->complete' );
check( isset( $GLOBALS['zs_test_options'][ ZS_FLEET_BK_OPT_LAST ]['snapshot_id'] ), 'zs_fleet_bk_run saves last-run summary option' );
$methods  = array_map( function ( $x ) { return $x[0] . ' ' . $x[1]; }, $GLOBALS['zs_test_http_log'] );
$expected = array(
	'POST /v1/backup/start',
	'POST /v1/backup/presign',
	'PUT /backups/example.test/77/db-001.sql.gz.age',
	'POST /v1/backup/presign',
	'PUT /backups/example.test/77/manifest.json.age',
	'POST /v1/backup/complete',
);
check( $methods === $expected, 'upload pipeline executed exact start -> presign -> PUT -> presign -> PUT -> complete sequence' );

/* ── Update engine manifest shape + backup_first validation ─────────────── */
$apply_bf = array(
	'manifest_version' => 1,
	'site'             => 'example.test',
	'expires_at'       => '2027-01-01T00:00:00Z',
	'nonce'            => 'n-bf-1',
	'mode'             => 'apply',
	'backup_first'     => true,
	'updates'          => array(
		array( 'type' => 'plugin', 'slug' => 'woocommerce', 'from' => '8.0.0', 'to' => '9.0.0', 'touches_db' => true ),
	),
);
$bad_bf                 = $apply_bf;
$bad_bf['backup_first'] = 'false';
check( zs_fleet_ue_validate_shape( $bad_bf ) !== '', 'string backup_first="false" rejected by validate_shape' );

// When DB dump fails, backup_first MUST abort apply with site_http=null & backup_gate_failed=true!
$GLOBALS['wpdb']              = new FakeWpdb();
$GLOBALS['wpdb']->fail_select = true;
$rep                          = zs_fleet_ue_run( $apply_bf );
check(
	isset( $rep['pre_update_backup']['ok'] ) && $rep['pre_update_backup']['ok'] === false
	&& $rep['site_http'] === null
	&& count( $rep['results'] ) === 1
	&& $rep['results'][0]['outcome'] === 'error'
	&& ! empty( $rep['results'][0]['backup_gate_failed'] ),
	'backup_first=true aborts apply cleanly on DB dump failure with site_http=null & backup_gate_failed=true'
);

zs_fleet_bk_rrmdir( $tmp );

echo "\n{$tests} tests, {$fails} failures\n";
exit( $fails > 0 ? 1 : 0 );
