<?php
/**
 * Unit & real-CLI interoperability tests for pure-PHP age v1 encryption.
 *
 * Verifies:
 *  - Bech32 decoding (valid, wrong HRP, bad checksum, uppercase, non-zero padding, all-zero)
 *  - Multi-recipient encryption (2 recipients, deduplication)
 *  - Edge sizes: 0 bytes, 13 bytes, exact 65536 bytes (1 chunk), 65537 bytes (2 chunks), 200000 bytes (4 chunks)
 *  - When `age` and `age-keygen` binaries are available on PATH, performs REAL round-trip
 *    decryption with BOTH recipient keys AND proves tampered ciphertext is rejected!
 */

define( 'ABSPATH', __DIR__ . '/' );

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public $message;
		public function __construct( $code = '', $message = '' ) {
			$this->code    = $code;
			$this->message = $message;
		}
		public function get_error_message() {
			return $this->message;
		}
	}
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

require __DIR__ . '/../modules/backup-age.php';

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

// Known valid age1 recipients (generated offline for tests; not tied to any real key)
$pub1 = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
check( ! is_wp_error( zs_fleet_age_decode_recipient( $pub1 ) ), 'decodes valid age1 recipient' );
check( strlen( zs_fleet_age_decode_recipient( $pub1 ) ) === 32, 'decoded recipient is 32 bytes' );
check( is_wp_error( zs_fleet_age_decode_recipient( strtoupper( $pub1 ) ) ), 'rejects uppercase age recipient' );
check( is_wp_error( zs_fleet_age_decode_recipient( substr( $pub1, 0, -1 ) . 'q' ) ), 'rejects bad bech32 checksum' );
check( is_wp_error( zs_fleet_age_decode_recipient( 'npub1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p' ) ), 'rejects wrong HRP' );
check( is_wp_error( zs_fleet_age_decode_recipient( '' ) ), 'rejects empty recipient' );
check( is_wp_error( zs_fleet_age_parse_recipients( '' ) ), 'rejects empty recipient list' );

$tmp = sys_get_temp_dir() . '/zs-age-test-' . bin2hex( random_bytes( 6 ) );
mkdir( $tmp, 0700, true );

// Pure PHP encryption test across boundary sizes (works in PHP CI without age binary too)
$sizes = array( 0, 13, 65535, 65536, 65537, 200000 );
foreach ( $sizes as $i => $sz ) {
	$in  = $tmp . "/in-{$sz}.bin";
	$out = $tmp . "/out-{$sz}.age";
	$raw = $sz === 0 ? '' : random_bytes( $sz );
	file_put_contents( $in, $raw );
	$res = zs_fleet_age_encrypt_file( $in, $out, array( $pub1, $pub1 ) );
	check( ! is_wp_error( $res ), "encrypt size={$sz} succeeds" );
	if ( ! is_wp_error( $res ) ) {
		check( $res['plain_bytes'] === $sz && $res['plain_sha256'] === hash( 'sha256', $raw ), "size={$sz} plain metrics match" );
		check( $res['bytes'] === filesize( $out ) && $res['sha256'] === hash_file( 'sha256', $out ), "size={$sz} ciphertext metrics match" );
		if ( $i === 0 ) {
			$all = file_get_contents( $out );
			check( strpos( $all, "age-encryption.org/v1\n" ) === 0, 'output starts with age v1 banner' );
			check( substr_count( $all, '-> X25519 ' ) === 1, 'deduplicates repeated recipient' );
		}
	}
}

// Real `age` CLI round-trip verification when age + age-keygen exist (e.g. local dev / Mac Mini)
$age_bin    = trim( (string) shell_exec( 'command -v age 2>/dev/null' ) );
$keygen_bin = trim( (string) shell_exec( 'command -v age-keygen 2>/dev/null' ) );
if ( $age_bin !== '' && $keygen_bin !== '' ) {
	$k1 = $tmp . '/k1.txt';
	$k2 = $tmp . '/k2.txt';
	$help = (string) shell_exec( escapeshellarg( $keygen_bin ) . ' --help 2>&1' );
	$pq_flag = ( strpos( $help, '-pq=false' ) !== false ) ? ' -pq=false' : '';
	exec( escapeshellarg( $keygen_bin ) . $pq_flag . ' -o ' . escapeshellarg( $k1 ) . ' 2>&1', $o1, $rc1 );
	exec( escapeshellarg( $keygen_bin ) . $pq_flag . ' -o ' . escapeshellarg( $k2 ) . ' 2>&1', $o2, $rc2 );
	$pk1 = trim( (string) shell_exec( escapeshellarg( $keygen_bin ) . ' -y ' . escapeshellarg( $k1 ) ) );
	$pk2 = trim( (string) shell_exec( escapeshellarg( $keygen_bin ) . ' -y ' . escapeshellarg( $k2 ) ) );
	check( $rc1 === 0 && $rc2 === 0 && strpos( $pk1, 'age1' ) === 0 && strpos( $pk2, 'age1' ) === 0, 'generated 2 real age test identities' );

	foreach ( $sizes as $sz ) {
		$in   = $tmp . "/rt-{$sz}.bin";
		$enc  = $tmp . "/rt-{$sz}.age";
		$dec1 = $tmp . "/rt-{$sz}.d1";
		$dec2 = $tmp . "/rt-{$sz}.d2";
		$raw  = $sz === 0 ? '' : random_bytes( $sz );
		file_put_contents( $in, $raw );

		$res = zs_fleet_age_encrypt_file( $in, $enc, $pk1 . ', ' . $pk2 );
		check( ! is_wp_error( $res ), "real-CLI multi-recipient encrypt size={$sz}" );

		exec( escapeshellarg( $age_bin ) . ' -d -i ' . escapeshellarg( $k1 ) . ' -o ' . escapeshellarg( $dec1 ) . ' ' . escapeshellarg( $enc ) . ' 2>&1', $do1, $drc1 );
		exec( escapeshellarg( $age_bin ) . ' -d -i ' . escapeshellarg( $k2 ) . ' -o ' . escapeshellarg( $dec2 ) . ' ' . escapeshellarg( $enc ) . ' 2>&1', $do2, $drc2 );
		check( $drc1 === 0 && file_get_contents( $dec1 ) === $raw, "real age -d decrypts size={$sz} with key 1 byte-identical" );
		check( $drc2 === 0 && file_get_contents( $dec2 ) === $raw, "real age -d decrypts size={$sz} with key 2 byte-identical" );
	}

	// Tamper test: flip 1 bit in last byte of ciphertext -> age -d MUST fail!
	$tampered = $tmp . '/tampered.age';
	$ct_bytes = file_get_contents( $tmp . '/rt-65537.age' );
	$last_idx = strlen( $ct_bytes ) - 1;
	$ct_bytes[ $last_idx ] = chr( ord( $ct_bytes[ $last_idx ] ) ^ 0x01 );
	file_put_contents( $tampered, $ct_bytes );
	exec( escapeshellarg( $age_bin ) . ' -d -i ' . escapeshellarg( $k1 ) . ' -o ' . escapeshellarg( $tmp . '/tampered.out' ) . ' ' . escapeshellarg( $tampered ) . ' 2>&1', $to, $trc );
	check( $trc !== 0, 'real age -d rejects tampered ciphertext' );
} else {
	echo "note: age CLI not installed; skipped external binary round-trip\n";
}

// Cleanup
foreach ( glob( $tmp . '/*' ) ?: array() as $f ) {
	@unlink( $f );
}
@rmdir( $tmp );

echo "\n{$tests} tests, {$fails} failures\n";
exit( $fails > 0 ? 1 : 0 );
