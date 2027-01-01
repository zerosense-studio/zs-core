<?php
/**
 * Module helper: Pure-PHP age v1 multi-recipient streaming encryption (ext-sodium).
 *
 * Implements the official age-encryption.org/v1 specification (X25519 recipients +
 * HKDF-SHA256 + ChaCha20-Poly1305 STREAM with 64 KiB chunks) using only PHP's built-in
 * ext-sodium and hash_hkdf(), with zero external binaries or shell execs.
 *
 * Ciphertext produced here decrypts natively with the official `age -d -i key.txt` CLI.
 * Private keys NEVER exist on any WordPress server: sites hold only `age1...` public keys.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

const ZS_FLEET_AGE_CHUNK_SIZE = 65536; // 64 KiB per age STREAM spec
const ZS_FLEET_AGE_BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

/**
 * Unpadded standard base64 required by age v1 headers and stanzas.
 */
function zs_fleet_age_b64( $raw ) {
	return rtrim( base64_encode( $raw ), '=' );
}

/**
 * Bech32 polymod helper (BIP-0173).
 */
function zs_fleet_age_bech32_polymod( $values ) {
	$gen = array( 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 );
	$chk = 1;
	foreach ( $values as $v ) {
		$b   = $chk >> 25;
		$chk = ( ( $chk & 0x1ffffff ) << 5 ) ^ $v;
		for ( $i = 0; $i < 5; $i++ ) {
			if ( ( ( $b >> $i ) & 1 ) !== 0 ) {
				$chk ^= $gen[ $i ];
			}
		}
	}
	return $chk;
}

/**
 * Bech32 HRP expansion (BIP-0173).
 */
function zs_fleet_age_bech32_hrp_expand( $hrp ) {
	$ret = array();
	$len = strlen( $hrp );
	for ( $i = 0; $i < $len; $i++ ) {
		$ret[] = ord( $hrp[ $i ] ) >> 5;
	}
	$ret[] = 0;
	for ( $i = 0; $i < $len; $i++ ) {
		$ret[] = ord( $hrp[ $i ] ) & 31;
	}
	return $ret;
}

/**
 * Decode an age X25519 public key (`age1...`) into 32 raw bytes.
 * Returns 32-byte binary string on success, or WP_Error on invalid syntax/checksum.
 */
function zs_fleet_age_decode_recipient( $pubkey ) {
	if ( ! is_string( $pubkey ) ) {
		return new WP_Error( 'age_bad_key', 'recipient public key must be a string' );
	}
	$s = trim( $pubkey );
	// age spec requires lowercase bech32 with HRP "age" (62 chars total for 32-byte X25519 key).
	if ( strpos( $s, 'age1pq1' ) === 0 ) {
		return new WP_Error( 'age_bad_key', 'post-quantum age1pq1 keys are not supported in pure PHP; generate a classic X25519 key with `age-keygen -pq=false`' );
	}
	if ( $s !== strtolower( $s ) || strpos( $s, 'age1' ) !== 0 || strlen( $s ) !== 62 ) {
		return new WP_Error( 'age_bad_key', 'invalid age1 recipient format' );
	}
	$data_part = substr( $s, 4 );
	$data      = array();
	$dlen      = strlen( $data_part );
	for ( $i = 0; $i < $dlen; $i++ ) {
		$pos = strpos( ZS_FLEET_AGE_BECH32_CHARSET, $data_part[ $i ] );
		if ( $pos === false ) {
			return new WP_Error( 'age_bad_key', 'invalid bech32 character in recipient' );
		}
		$data[] = $pos;
	}
	$expanded = array_merge( zs_fleet_age_bech32_hrp_expand( 'age' ), $data );
	if ( zs_fleet_age_bech32_polymod( $expanded ) !== 1 ) {
		return new WP_Error( 'age_bad_key', 'invalid bech32 checksum in recipient' );
	}
	// Strip 6-char checksum and convert 5-bit groups to 8-bit bytes.
	$payload5 = array_slice( $data, 0, count( $data ) - 6 );
	$acc      = 0;
	$bits     = 0;
	$bytes    = '';
	foreach ( $payload5 as $val ) {
		$acc   = ( $acc << 5 ) | $val;
		$bits += 5;
		while ( $bits >= 8 ) {
			$bits  -= 8;
			$bytes .= chr( ( $acc >> $bits ) & 0xff );
		}
	}
	// Reject non-zero trailing padding bits or >4 padding bits per BIP-0173.
	if ( $bits >= 5 || ( ( $acc << ( 8 - $bits ) ) & 0xff ) !== 0 ) {
		return new WP_Error( 'age_bad_key', 'invalid bech32 bit padding in recipient' );
	}
	if ( strlen( $bytes ) !== 32 ) {
		return new WP_Error( 'age_bad_key', 'decoded recipient key is not 32 bytes' );
	}
	if ( $bytes === str_repeat( "\0", 32 ) ) {
		return new WP_Error( 'age_bad_key', 'all-zero X25519 recipient rejected' );
	}
	return $bytes;
}

/**
 * Parse a list (array or comma/whitespace-separated string) of `age1...` public keys.
 * Returns array of 32-byte raw public keys (deduplicated) or WP_Error.
 */
function zs_fleet_age_parse_recipients( $recipients ) {
	if ( is_string( $recipients ) ) {
		$list = preg_split( '/[\s,]+/', trim( $recipients ), -1, PREG_SPLIT_NO_EMPTY );
	} elseif ( is_array( $recipients ) ) {
		$list = $recipients;
	} else {
		return new WP_Error( 'age_no_recipients', 'recipients must be a string or array' );
	}
	if ( empty( $list ) ) {
		return new WP_Error( 'age_no_recipients', 'at least one age1 recipient is required' );
	}
	$raw_keys = array();
	$seen     = array();
	foreach ( $list as $r ) {
		$dec = zs_fleet_age_decode_recipient( $r );
		if ( is_wp_error( $dec ) ) {
			return $dec;
		}
		$hex = bin2hex( $dec );
		if ( ! isset( $seen[ $hex ] ) ) {
			$seen[ $hex ] = true;
			$raw_keys[]   = $dec;
		}
	}
	return $raw_keys;
}

/**
 * Build the 12-byte STREAM ChaCha20-Poly1305 nonce:
 *   bytes 0..10 = big-endian unsigned 88-bit chunk counter
 *   byte  11    = 0x00 (non-final) or 0x01 (final chunk)
 */
function zs_fleet_age_stream_nonce( $counter, $is_final ) {
	return "\x00\x00\x00" . pack( 'J', (int) $counter ) . ( $is_final ? "\x01" : "\x00" );
}

function zs_fleet_age_zero( &$buf ) {
	if ( is_string( $buf ) && $buf !== '' && extension_loaded( 'sodium' ) && function_exists( 'sodium_memzero' ) ) {
		sodium_memzero( $buf );
	}
}

/**
 * Build the complete age v1 header (version line + X25519 stanzas + MAC line)
 * for a given 16-byte $file_key and list of raw 32-byte X25519 public keys.
 */
function zs_fleet_age_build_header( $file_key, $raw_recipients ) {
	$stanzas = '';
	$zero12  = str_repeat( "\0", 12 );
	foreach ( $raw_recipients as $recipient_pk ) {
		$ephem_sk = random_bytes( 32 );
		$ephem_pk = sodium_crypto_scalarmult_base( $ephem_sk );
		try {
			$shared = sodium_crypto_scalarmult( $ephem_sk, $recipient_pk );
		} catch ( Throwable $e ) {
			zs_fleet_age_zero( $ephem_sk );
			return new WP_Error( 'age_scalarmult', 'low-order X25519 recipient rejected' );
		}
		if ( strlen( $shared ) !== 32 || $shared === str_repeat( "\0", 32 ) ) {
			zs_fleet_age_zero( $ephem_sk );
			zs_fleet_age_zero( $shared );
			return new WP_Error( 'age_scalarmult', 'invalid X25519 shared secret' );
		}
		$salt     = $ephem_pk . $recipient_pk;
		$wrap_key = hash_hkdf( 'sha256', $shared, 32, 'age-encryption.org/v1/X25519', $salt );
		$wrapped  = sodium_crypto_aead_chacha20poly1305_ietf_encrypt( $file_key, '', $zero12, $wrap_key );

		zs_fleet_age_zero( $ephem_sk );
		zs_fleet_age_zero( $shared );
		zs_fleet_age_zero( $wrap_key );

		$stanzas .= '-> X25519 ' . zs_fleet_age_b64( $ephem_pk ) . "\n";
		$stanzas .= zs_fleet_age_b64( $wrapped ) . "\n";
	}
	$header_no_mac = "age-encryption.org/v1\n" . $stanzas . '---';
	$hmac_key      = hash_hkdf( 'sha256', $file_key, 32, 'header', '' );
	$mac           = hash_hmac( 'sha256', $header_no_mac, $hmac_key, true );
	zs_fleet_age_zero( $hmac_key );
	return $header_no_mac . ' ' . zs_fleet_age_b64( $mac ) . "\n";
}

/**
 * Stream-encrypt $in_path to $out_path using age v1 multi-recipient encryption.
 * Requires native ext-sodium (not WordPress's sodium_compat polyfill, whose
 * sodium_memzero throws). Runs in O(64 KiB) constant RAM and returns
 * { bytes, sha256, plain_bytes, plain_sha256 } or WP_Error on any failure.
 */
function zs_fleet_age_encrypt_file( $in_path, $out_path, $recipients ) {
	if ( ! extension_loaded( 'sodium' ) || ! function_exists( 'sodium_crypto_scalarmult' ) || ! function_exists( 'sodium_crypto_aead_chacha20poly1305_ietf_encrypt' ) ) {
		return new WP_Error( 'age_no_sodium', 'native ext-sodium is required for age encryption' );
	}
	if ( ! function_exists( 'hash_hkdf' ) ) {
		return new WP_Error( 'age_no_hkdf', 'hash_hkdf() is required for age encryption' );
	}
	$raw_keys = zs_fleet_age_parse_recipients( $recipients );
	if ( is_wp_error( $raw_keys ) ) {
		return $raw_keys;
	}
	if ( ! is_file( $in_path ) || ! is_readable( $in_path ) ) {
		return new WP_Error( 'age_io', 'input file unreadable' );
	}

	$in_fp = @fopen( $in_path, 'rb' );
	if ( ! $in_fp ) {
		return new WP_Error( 'age_io', 'could not open input file' );
	}
	$out_fp = @fopen( $out_path, 'wb' );
	if ( ! $out_fp ) {
		fclose( $in_fp );
		return new WP_Error( 'age_io', 'could not open output file' );
	}
	@chmod( $out_path, 0600 );

	$file_key    = random_bytes( 16 );
	$stream_salt = random_bytes( 16 );
	$payload_key = '';
	$out_hash    = hash_init( 'sha256' );
	$plain_hash  = hash_init( 'sha256' );
	$out_bytes   = 0;
	$plain_bytes = 0;

	$write_out = function ( $data ) use ( $out_fp, $out_hash, &$out_bytes ) {
		$len = strlen( $data );
		if ( $len === 0 ) {
			return true;
		}
		$written = 0;
		while ( $written < $len ) {
			$n = fwrite( $out_fp, substr( $data, $written ) );
			if ( $n === false || $n === 0 ) {
				return false;
			}
			$written += $n;
		}
		hash_update( $out_hash, $data );
		$out_bytes += $len;
		return true;
	};

	$read_chunk = function () use ( $in_fp ) {
		$buf = '';
		while ( strlen( $buf ) < ZS_FLEET_AGE_CHUNK_SIZE && ! feof( $in_fp ) ) {
			$piece = fread( $in_fp, ZS_FLEET_AGE_CHUNK_SIZE - strlen( $buf ) );
			if ( $piece === false ) {
				return false;
			}
			if ( $piece === '' ) {
				break;
			}
			$buf .= $piece;
		}
		return $buf;
	};

	try {
		$header = zs_fleet_age_build_header( $file_key, $raw_keys );
		if ( is_wp_error( $header ) ) {
			throw new RuntimeException( $header->get_error_message() );
		}
		$payload_key = hash_hkdf( 'sha256', $file_key, 32, 'payload', $stream_salt );

		if ( ! $write_out( $header ) || ! $write_out( $stream_salt ) ) {
			throw new RuntimeException( 'failed writing age header' );
		}

		// One-chunk lookahead guarantees exact-multiple-of-64KiB files end with a full
		// final chunk (no forbidden trailing 0-byte chunk) while 0-byte files emit one
		// final 0-byte chunk per the age STREAM specification.
		$cur = $read_chunk();
		if ( $cur === false ) {
			throw new RuntimeException( 'failed reading input file' );
		}
		$counter = 0;
		while ( true ) {
			$next = ( $cur === '' ) ? '' : $read_chunk();
			if ( $next === false ) {
				throw new RuntimeException( 'failed reading input file' );
			}
			$is_final = ( $next === '' );
			if ( $cur !== '' ) {
				hash_update( $plain_hash, $cur );
				$plain_bytes += strlen( $cur );
			}
			$nonce = zs_fleet_age_stream_nonce( $counter, $is_final );
			$ct    = sodium_crypto_aead_chacha20poly1305_ietf_encrypt( $cur, '', $nonce, $payload_key );
			if ( ! $write_out( $ct ) ) {
				throw new RuntimeException( 'failed writing ciphertext chunk' );
			}
			if ( $is_final ) {
				break;
			}
			$cur = $next;
			$counter++;
		}
	} catch ( Throwable $e ) {
		fclose( $in_fp );
		fclose( $out_fp );
		@unlink( $out_path );
		zs_fleet_age_zero( $file_key );
		zs_fleet_age_zero( $payload_key );
		return new WP_Error( 'age_encrypt_fail', $e->getMessage() );
	}

	fclose( $in_fp );
	fclose( $out_fp );
	zs_fleet_age_zero( $file_key );
	zs_fleet_age_zero( $payload_key );

	return array(
		'bytes'        => $out_bytes,
		'sha256'       => hash_final( $out_hash ),
		'plain_bytes'  => $plain_bytes,
		'plain_sha256' => hash_final( $plain_hash ),
	);
}
