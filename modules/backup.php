<?php
/**
 * Module: Fleet Hybrid Backup Engine (zs-core)
 *
 * Provides two capabilities using zero external binaries (pure PHP + native ext-sodium):
 *  1. Pre-update DB backups (`backup_first: true` inside a signed `apply` manifest)
 *     and on-demand `mode: "backup"` manifests on any enrolled site with
 *     ZS_FLEET_BACKUP_PUBKEYS configured.
 *  2. Scheduled generational full backups (DB + WP_CONTENT_DIR + wp-config.php) on
 *     external sites when ZS_FLEET_BACKUP_SCHEDULE is explicitly enabled (`daily`/`weekly`).
 *
 * ── SAFETY: ships INERT ────────────────────────────────────────────────────
 * - Requires native `ext-sodium`, valid `ZS_FLEET_BACKUP_PUBKEYS` (`age1...`), and
 *   Fleet enrollment (`ZS_FLEET_UE_SITE_TOKEN`). Otherwise completely inert.
 * - Scheduled cron runs stay OFF unless `ZS_FLEET_BACKUP_SCHEDULE` is `'daily'` or `'weekly'`.
 * - Private keys NEVER touch any WordPress host; encrypted parts are uploaded and unlinked
 *   incrementally (peak temp disk = compressed DB or largest single-file tar + up to 2 parts
 *   for plaintext slice and ciphertext), and all staging files are cleaned up in try/finally + shutdown.
 * - Temp staging dir & lock live STRICTLY outside ABSPATH, WP_CONTENT_DIR, and
 *   DOCUMENT_ROOT, verified owned by current UID with mode 0700.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'ZS_FLEET_BACKUP_PUBKEYS' ) ) {
	// Comma-separated string or array of `age1...` X25519 public keys. Empty -> inert.
	define( 'ZS_FLEET_BACKUP_PUBKEYS', '' );
}
if ( ! defined( 'ZS_FLEET_BACKUP_SCHEDULE' ) ) {
	// '' (disabled, default), 'daily', or 'weekly' (for external sites).
	define( 'ZS_FLEET_BACKUP_SCHEDULE', '' );
}
if ( ! defined( 'ZS_FLEET_BACKUP_PART_BYTES' ) ) {
	// Target plaintext chunk size before age encryption (default 12 MiB; clamped >= 512 KiB).
	define( 'ZS_FLEET_BACKUP_PART_BYTES', 12582912 );
}

const ZS_FLEET_BK_HOOK            = 'zs_fleet_bk_scheduled';
const ZS_FLEET_BK_RETRY_HOOK      = 'zs_fleet_bk_scheduled_retry';
const ZS_FLEET_BK_OPT_FILE_INDEX  = 'zs_fleet_bk_file_index';
const ZS_FLEET_BK_OPT_LAST        = 'zs_fleet_bk_last_run';
const ZS_FLEET_BK_SQL_BATCH       = 200;
const ZS_FLEET_BK_INSERT_MAX_B    = 262144; // 256 KiB per INSERT statement (safe below max_allowed_packet)
const ZS_FLEET_BK_MAX_CHAIN_DEPTH = 12;     // Force fresh base before zs-backup's 14-hop restore cap

add_action( 'init', 'zs_fleet_bk_schedule' );
add_action( ZS_FLEET_BK_HOOK, 'zs_fleet_bk_cron_run' );
add_action( ZS_FLEET_BK_RETRY_HOOK, 'zs_fleet_bk_cron_run' );

/* ──────────────────────────────────────────────────────────────────────────
 * CHECKED I/O & GZIP STREAM HELPERS (never allow silent truncation on full disk)
 * ────────────────────────────────────────────────────────────────────────── */

function zs_fleet_bk_fwrite_all( $fp, $data ) {
	$len = strlen( $data );
	if ( $len === 0 ) {
		return;
	}
	$written = 0;
	while ( $written < $len ) {
		$n = fwrite( $fp, $written === 0 ? $data : substr( $data, $written ) );
		if ( $n === false || $n === 0 ) {
			throw new RuntimeException( 'short/failed fwrite (disk full or quota exceeded)' );
		}
		$written += $n;
	}
}

/**
 * Open a checked gzip file stream using deflate_init(ZLIB_ENCODING_GZIP) + raw fwrite/fflush.
 * Unlike PHP's gzclose() (which aliases fclose and hides final-flush errors on disk-full or
 * file-size-limit hits), finishing via deflate_add(ZLIB_FINISH) + zs_fleet_bk_fwrite_all() +
 * fflush() guarantees every compressed byte and the 8-byte gzip CRC/size trailer hit disk.
 */
function zs_fleet_bk_gzip_open( $path, $level = 6 ) {
	if ( ! function_exists( 'deflate_init' ) ) {
		throw new RuntimeException( 'zlib deflate_init() is required for backups' );
	}
	$fp = @fopen( $path, 'wb' );
	if ( ! $fp ) {
		throw new RuntimeException( 'could not open gzip output file: ' . basename( $path ) );
	}
	@chmod( $path, 0600 );
	$ctx = deflate_init( ZLIB_ENCODING_GZIP, array( 'level' => $level ) );
	if ( $ctx === false ) {
		fclose( $fp );
		@unlink( $path );
		throw new RuntimeException( 'deflate_init failed' );
	}
	return array(
		'fp'     => $fp,
		'ctx'    => $ctx,
		'path'   => $path,
		'bytes'  => 0,
		'closed' => false,
	);
}

function zs_fleet_bk_gzip_write( &$stream, $data ) {
	if ( $data === '' ) {
		return;
	}
	$out = deflate_add( $stream['ctx'], $data, ZLIB_NO_FLUSH );
	if ( $out === false ) {
		throw new RuntimeException( 'deflate_add failed' );
	}
	if ( $out !== '' ) {
		zs_fleet_bk_fwrite_all( $stream['fp'], $out );
		$stream['bytes'] += strlen( $out );
	}
}

function zs_fleet_bk_gzip_close( &$stream ) {
	if ( $stream['closed'] ) {
		return;
	}
	$stream['closed'] = true;
	try {
		$tail = deflate_add( $stream['ctx'], '', ZLIB_FINISH );
		if ( $tail === false ) {
			throw new RuntimeException( 'deflate_add finish failed' );
		}
		if ( $tail !== '' ) {
			zs_fleet_bk_fwrite_all( $stream['fp'], $tail );
			$stream['bytes'] += strlen( $tail );
		}
		if ( fflush( $stream['fp'] ) !== true ) {
			throw new RuntimeException( 'fflush failed closing gzip stream (disk full)' );
		}
		if ( fclose( $stream['fp'] ) !== true ) {
			throw new RuntimeException( 'fclose failed closing gzip stream (disk full)' );
		}
		clearstatcache( true, $stream['path'] );
		$actual = @filesize( $stream['path'] );
		if ( $actual === false || $actual !== $stream['bytes'] ) {
			throw new RuntimeException( 'gzip output truncated on disk (expected ' . $stream['bytes'] . ', got ' . (int) $actual . ')' );
		}
	} catch ( Throwable $e ) {
		if ( is_resource( $stream['fp'] ) ) {
			@fclose( $stream['fp'] );
		}
		@unlink( $stream['path'] );
		throw $e;
	}
}

function zs_fleet_bk_gzip_abort( &$stream ) {
	if ( ! is_array( $stream ) || ! empty( $stream['closed'] ) ) {
		return;
	}
	$stream['closed'] = true;
	if ( isset( $stream['fp'] ) && is_resource( $stream['fp'] ) ) {
		@fclose( $stream['fp'] );
	}
	if ( ! empty( $stream['path'] ) ) {
		@unlink( $stream['path'] );
	}
}

function zs_fleet_bk_rrmdir( $dir ) {
	if ( ! is_dir( $dir ) || is_link( $dir ) ) {
		return;
	}
	foreach ( scandir( $dir ) ?: array() as $item ) {
		if ( $item === '.' || $item === '..' ) {
			continue;
		}
		$p = $dir . '/' . $item;
		if ( is_dir( $p ) && ! is_link( $p ) ) {
			zs_fleet_bk_rrmdir( $p );
		} else {
			@unlink( $p );
		}
	}
	@rmdir( $dir );
}

/* ──────────────────────────────────────────────────────────────────────────
 * PURE HELPERS (unit-testable without WordPress)
 * ────────────────────────────────────────────────────────────────────────── */

function zs_fleet_bk_should_exclude( $rel_path ) {
	$p = ltrim( str_replace( '\\', '/', (string) $rel_path ), '/' );
	if ( $p === '' ) {
		return true;
	}
	if ( $p === 'wp-config.php' ) {
		return false;
	}
	if ( strpos( $p, 'wp-content/' ) !== 0 ) {
		return true;
	}
	$excluded_prefixes = array(
		'wp-content/cache/',
		'wp-content/litespeed/',
		'wp-content/w3tc-cache/',
		'wp-content/et-cache/',
		'wp-content/wp-rocket-cache/',
		'wp-content/zs-fleet-stash/',
		'wp-content/upgrade/',
		'wp-content/upgrade-temp-backup/',
		'wp-content/ai1wm-backups/',
		'wp-content/updraft/',
		'wp-content/backups-dup-pro/',
		'wp-content/backups-dup-lite/',
		'wp-content/wpvividbackups/',
		'wp-content/backups/',
	);
	foreach ( $excluded_prefixes as $pref ) {
		if ( strpos( $p, $pref ) === 0 || rtrim( $pref, '/' ) === $p ) {
			return true;
		}
	}
	if ( $p === 'wp-content/debug.log' ) {
		return true;
	}
	if ( preg_match( '#/(?:\.git|node_modules)(?:/|$)#', '/' . $p ) === 1 ) {
		return true;
	}
	if ( preg_match( '/\.(?:log|tmp|part|swp|bak)$/i', $p ) === 1 ) {
		return true;
	}
	return false;
}

/**
 * ISO weekly generation identifier (`gen-YYYY-Www`).
 */
function zs_fleet_bk_generation_id( $timestamp = null ) {
	$ts = ( $timestamp === null ) ? time() : (int) $timestamp;
	return 'gen-' . gmdate( 'o-\WW', $ts );
}

function zs_fleet_bk_new_snapshot_id( $prefix = '' ) {
	$base = gmdate( 'Ymd-His' ) . '-' . bin2hex( random_bytes( 3 ) );
	return $prefix !== '' ? ( $prefix . '-' . $base ) : $base;
}

function zs_fleet_bk_is_outside_webroot( $dir, $webroot, $wp_content = '', $doc_root = '' ) {
	$norm = function ( $p ) {
		if ( ! is_string( $p ) || $p === '' ) {
			return '';
		}
		$real = realpath( $p );
		$use  = ( $real !== false ) ? $real : $p;
		return rtrim( str_replace( '\\', '/', $use ), '/' );
	};
	$d = $norm( $dir );
	if ( $d === '' ) {
		return false;
	}
	foreach ( array( $webroot, $wp_content, $doc_root ) as $root ) {
		$r = $norm( $root );
		if ( $r !== '' && ( $d === $r || strpos( $d, $r . '/' ) === 0 ) ) {
			return false;
		}
	}
	return true;
}

/**
 * Compute incremental file diff against a previous generation's index.
 * - Forces a fresh `base` snapshot when ISO week changes OR when `chain_depth >= ZS_FLEET_BK_MAX_CHAIN_DEPTH`
 *   (bounds chain length even if many on-demand full backups run in one week).
 * - Never marks files under `$skipped_prefixes` (unreadable dirs during scan) as deleted.
 */
function zs_fleet_bk_compute_file_diff( $current_map, $prev_state, $generation_id, $skipped_prefixes = array() ) {
	$prev_depth = ( is_array( $prev_state ) && isset( $prev_state['chain_depth'] ) )
		? (int) $prev_state['chain_depth']
		: 1;
	$same_gen   = is_array( $prev_state )
		&& isset( $prev_state['generation_id'], $prev_state['snapshot_id'], $prev_state['files'] )
		&& $prev_state['generation_id'] === $generation_id
		&& is_array( $prev_state['files'] )
		&& $prev_depth < ZS_FLEET_BK_MAX_CHAIN_DEPTH;

	if ( ! $same_gen ) {
		$all = array_keys( $current_map );
		sort( $all );
		return array(
			'mode'               => 'base',
			'chain_depth'        => 1,
			'parent_snapshot_id' => null,
			'changed'            => $all,
			'deleted'            => array(),
		);
	}

	$under_skipped = function ( $rel ) use ( $skipped_prefixes ) {
		foreach ( (array) $skipped_prefixes as $sp ) {
			$p = rtrim( (string) $sp, '/' );
			if ( $p !== '' && ( $rel === $p || strpos( $rel, $p . '/' ) === 0 ) ) {
				return true;
			}
		}
		return false;
	};

	$prev_files = $prev_state['files'];
	$changed    = array();
	foreach ( $current_map as $rel => $meta ) {
		if ( ! isset( $prev_files[ $rel ] ) || $prev_files[ $rel ] !== $meta ) {
			$changed[] = $rel;
		}
	}
	$deleted = array();
	foreach ( $prev_files as $rel => $_meta ) {
		if ( ! isset( $current_map[ $rel ] ) && ! $under_skipped( $rel ) ) {
			$deleted[] = $rel;
		}
	}
	sort( $changed );
	sort( $deleted );
	return array(
		'mode'               => 'incremental',
		'chain_depth'        => $prev_depth + 1,
		'parent_snapshot_id' => (string) $prev_state['snapshot_id'],
		'changed'            => $changed,
		'deleted'            => $deleted,
	);
}

function zs_fleet_bk_tar_header_blocks( $rel_path, $size, $mtime = 0, $mode = 0644 ) {
	$size = (int) $size;
	if ( $size < 0 || $size > 077777777777 ) {
		throw new RuntimeException( 'file size out of ustar range: ' . $rel_path );
	}
	$mtime    = max( 0, min( 077777777777, (int) $mtime ) );
	$rel_path = ltrim( str_replace( '\\', '/', $rel_path ), '/' );
	$out      = '';

	if ( strlen( $rel_path ) > 100 ) {
		$long_data = $rel_path . "\0";
		$out      .= zs_fleet_bk_tar_raw_header( '././@LongLink', strlen( $long_data ), 0, 0644, 'L' );
		$out      .= $long_data;
		$pad       = ( 512 - ( strlen( $long_data ) % 512 ) ) % 512;
		if ( $pad > 0 ) {
			$out .= str_repeat( "\0", $pad );
		}
		$short_name = substr( $rel_path, 0, 100 );
	} else {
		$short_name = $rel_path;
	}

	$out .= zs_fleet_bk_tar_raw_header( $short_name, $size, $mtime, $mode, '0' );
	return $out;
}

function zs_fleet_bk_tar_raw_header( $name, $size, $mtime, $mode, $typeflag ) {
	$hdr  = str_pad( substr( $name, 0, 100 ), 100, "\0" );
	$hdr .= sprintf( "%07o\0", $mode & 07777 );
	$hdr .= sprintf( "%07o\0", 0 );
	$hdr .= sprintf( "%07o\0", 0 );
	$hdr .= sprintf( "%011o\0", (int) $size );
	$hdr .= sprintf( "%011o\0", (int) $mtime );
	$hdr .= '        ';
	$hdr .= $typeflag;
	$hdr .= str_repeat( "\0", 100 );
	$hdr .= "ustar\0";
	$hdr .= '00';
	$hdr .= str_repeat( "\0", 32 );
	$hdr .= str_repeat( "\0", 32 );
	$hdr .= sprintf( "%07o\0", 0 );
	$hdr .= sprintf( "%07o\0", 0 );
	$hdr .= str_repeat( "\0", 155 );
	$hdr .= str_repeat( "\0", 12 );

	$sum = 0;
	for ( $i = 0; $i < 512; $i++ ) {
		$sum += ord( $hdr[ $i ] );
	}
	$chk = sprintf( "%06o\0 ", $sum );
	return substr_replace( $hdr, $chk, 148, 8 );
}

function zs_fleet_bk_tar_append_file( &$gz_stream, $abs_path, $rel_path ) {
	clearstatcache( true, $abs_path );
	$stat = @stat( $abs_path );
	if ( ! is_array( $stat ) ) {
		throw new RuntimeException( 'could not stat file: ' . $rel_path );
	}
	$size  = (int) $stat['size'];
	$mtime = (int) $stat['mtime'];
	$fp    = @fopen( $abs_path, 'rb' );
	if ( ! $fp ) {
		throw new RuntimeException( 'could not open file: ' . $rel_path );
	}
	try {
		$hdr = zs_fleet_bk_tar_header_blocks( $rel_path, $size, $mtime, 0644 );
		zs_fleet_bk_gzip_write( $gz_stream, $hdr );

		$read_total = 0;
		while ( $read_total < $size ) {
			$chunk = fread( $fp, min( 65536, $size - $read_total ) );
			if ( $chunk === false ) {
				throw new RuntimeException( 'fread failed on file: ' . $rel_path );
			}
			if ( $chunk === '' ) {
				throw new RuntimeException( 'file truncated during backup read: ' . $rel_path );
			}
			zs_fleet_bk_gzip_write( $gz_stream, $chunk );
			$read_total += strlen( $chunk );
		}
		$tail_pad = ( 512 - ( $size % 512 ) ) % 512;
		if ( $tail_pad > 0 ) {
			zs_fleet_bk_gzip_write( $gz_stream, str_repeat( "\0", $tail_pad ) );
		}
	} finally {
		fclose( $fp );
	}
	return $size;
}

/**
 * Split an arbitrary file into age-encrypted chunks of at most $part_target_bytes plaintext each,
 * verifying total read bytes equal original file size (rejecting premature EOF / truncation).
 */
function zs_fleet_bk_split_and_encrypt_file( $in_path, $name_prefix, $suffix, $work_dir, $recipients, $part_target_bytes, $on_part = null, $split_group = null ) {
	if ( ! is_int( $part_target_bytes ) || $part_target_bytes < 1024 ) {
		return new WP_Error( 'bk_bad_part_target', 'part_target_bytes must be >= 1024' );
	}
	if ( ! is_file( $in_path ) || ! is_readable( $in_path ) ) {
		return new WP_Error( 'bk_io', 'source file missing for encryption' );
	}
	clearstatcache( true, $in_path );
	$total = filesize( $in_path );
	if ( $total === false || $total < 1 ) {
		return new WP_Error( 'bk_io', 'source file empty or unreadable' );
	}

	$emit_part = function ( $part_desc ) use ( $on_part ) {
		if ( is_callable( $on_part ) ) {
			return call_user_func( $on_part, $part_desc );
		}
		return $part_desc;
	};

	if ( $total <= $part_target_bytes ) {
		$part_name = $name_prefix . $suffix;
		$age_path  = $work_dir . '/' . $part_name;
		$enc       = zs_fleet_age_encrypt_file( $in_path, $age_path, $recipients );
		if ( is_wp_error( $enc ) ) {
			return $enc;
		}
		if ( $enc['plain_bytes'] !== $total ) {
			@unlink( $age_path );
			return new WP_Error( 'bk_split_trunc', 'source file changed size during encryption' );
		}
		$desc = array(
			'name'         => $part_name,
			'path'         => $age_path,
			'bytes'        => $enc['bytes'],
			'sha256'       => $enc['sha256'],
			'plain_bytes'  => $enc['plain_bytes'],
			'plain_sha256' => $enc['plain_sha256'],
		);
		if ( $split_group !== null ) {
			$desc['split_group'] = $split_group;
		}
		$emitted = $emit_part( $desc );
		if ( is_wp_error( $emitted ) ) {
			return $emitted;
		}
		return array( $emitted );
	}

	$fp = @fopen( $in_path, 'rb' );
	if ( ! $fp ) {
		return new WP_Error( 'bk_io', 'could not open source file for split' );
	}
	$parts      = array();
	$idx        = 0;
	$total_read = 0;
	try {
		while ( $total_read < $total ) {
			$idx++;
			$slice_path = $work_dir . sprintf( '/%s-slice-%03d.tmp', $name_prefix, $idx );
			$out        = @fopen( $slice_path, 'wb' );
			if ( ! $out ) {
				throw new RuntimeException( 'could not create split slice' );
			}
			@chmod( $slice_path, 0600 );
			$written = 0;
			$want    = min( $part_target_bytes, $total - $total_read );
			try {
				while ( $written < $want ) {
					$chunk = fread( $fp, min( 65536, $want - $written ) );
					if ( $chunk === false ) {
						throw new RuntimeException( 'fread failed during split' );
					}
					if ( $chunk === '' ) {
						throw new RuntimeException( 'premature EOF during split (expected ' . $total . ' bytes, read ' . ( $total_read + $written ) . ')' );
					}
					zs_fleet_bk_fwrite_all( $out, $chunk );
					$written += strlen( $chunk );
				}
				if ( fflush( $out ) !== true ) {
					throw new RuntimeException( 'fflush failed on split slice' );
				}
			} finally {
				fclose( $out );
			}
			$total_read += $written;
			$part_name   = sprintf( '%s-p%03d%s', $name_prefix, $idx, $suffix );
			$age_path    = $work_dir . '/' . $part_name;
			$enc         = zs_fleet_age_encrypt_file( $slice_path, $age_path, $recipients );
			@unlink( $slice_path );
			if ( is_wp_error( $enc ) ) {
				return $enc;
			}
			$desc = array(
				'name'         => $part_name,
				'path'         => $age_path,
				'bytes'        => $enc['bytes'],
				'sha256'       => $enc['sha256'],
				'plain_bytes'  => $enc['plain_bytes'],
				'plain_sha256' => $enc['plain_sha256'],
			);
			if ( $split_group !== null ) {
				$desc['split_group'] = $split_group;
			}
			$emitted = $emit_part( $desc );
			if ( is_wp_error( $emitted ) ) {
				return $emitted;
			}
			$parts[] = $emitted;
		}
	} catch ( Throwable $e ) {
		return new WP_Error( 'bk_split_io', $e->getMessage() );
	} finally {
		fclose( $fp );
	}
	return $parts;
}

/**
 * Pack files into gzipped tar parts strictly bounded by $part_target_bytes (splitting any
 * oversized single file across `files-NNN-p001.tar.gz.age`, ... with `split_group` metadata).
 * Tracks `$skipped_files` so callers never record un-archived files as backed up in the index.
 */
function zs_fleet_bk_pack_and_encrypt_files( $abs_by_rel, $rel_paths, $work_dir, $recipients, $part_target_bytes, $on_part = null, &$warnings = null, &$skipped_files = null ) {
	$parts = array();
	if ( ! is_array( $warnings ) ) {
		$warnings = array();
	}
	if ( ! is_array( $skipped_files ) ) {
		$skipped_files = array();
	}
	if ( empty( $rel_paths ) ) {
		return $parts;
	}

	$idx      = 0;
	$gz       = null;
	$raw_path = '';
	$entries  = 0;
	$raw_est  = 0;

	$open_part = function () use ( &$idx, &$gz, &$raw_path, &$entries, &$raw_est, $work_dir ) {
		$idx++;
		$entries  = 0;
		$raw_est  = 0;
		$raw_path = $work_dir . sprintf( '/files-%03d.tar.gz', $idx );
		try {
			$gz = zs_fleet_bk_gzip_open( $raw_path, 6 );
		} catch ( Throwable $e ) {
			return new WP_Error( 'bk_tar_open', $e->getMessage() );
		}
		return true;
	};

	$close_and_encrypt = function () use ( &$idx, &$gz, &$raw_path, &$entries, &$parts, $work_dir, $recipients, $part_target_bytes, $on_part ) {
		if ( ! is_array( $gz ) ) {
			return true;
		}
		if ( $entries === 0 ) {
			zs_fleet_bk_gzip_abort( $gz );
			$gz = null;
			return true;
		}
		try {
			zs_fleet_bk_gzip_write( $gz, str_repeat( "\0", 1024 ) );
			zs_fleet_bk_gzip_close( $gz );
		} catch ( Throwable $e ) {
			zs_fleet_bk_gzip_abort( $gz );
			$gz = null;
			return new WP_Error( 'bk_tar_close', $e->getMessage() );
		}
		$gz = null;

		$prefix = sprintf( 'files-%03d', $idx );
		clearstatcache( true, $raw_path );
		$final_sz    = @filesize( $raw_path );
		$split_group = ( is_int( $final_sz ) && $final_sz > $part_target_bytes ) ? ( $prefix . '.tar.gz' ) : null;
		$emitted     = zs_fleet_bk_split_and_encrypt_file(
			$raw_path,
			$prefix,
			'.tar.gz.age',
			$work_dir,
			$recipients,
			$part_target_bytes,
			$on_part,
			$split_group
		);
		@unlink( $raw_path );
		if ( is_wp_error( $emitted ) ) {
			return $emitted;
		}
		$parts = array_merge( $parts, $emitted );
		return true;
	};

	$opened = $open_part();
	if ( is_wp_error( $opened ) ) {
		return $opened;
	}

	foreach ( $rel_paths as $rel ) {
		$abs = isset( $abs_by_rel[ $rel ] ) ? $abs_by_rel[ $rel ] : '';
		if ( $abs === '' || ! is_file( $abs ) || is_link( $abs ) || ! is_readable( $abs ) ) {
			if ( $rel === 'wp-config.php' ) {
				zs_fleet_bk_gzip_abort( $gz );
				return new WP_Error( 'bk_missing_cfg', 'wp-config.php became unreadable during backup' );
			}
			$warnings[]      = 'skipped unreadable/vanished file: ' . $rel;
			$skipped_files[] = $rel;
			continue;
		}
		clearstatcache( true, $abs );
		$fsize = (int) @filesize( $abs );

		if ( $entries > 0 && ( max( $gz['bytes'], $raw_est ) + $fsize + 1024 ) > $part_target_bytes ) {
			$cl = $close_and_encrypt();
			if ( is_wp_error( $cl ) ) {
				return $cl;
			}
			$opened = $open_part();
			if ( is_wp_error( $opened ) ) {
				return $opened;
			}
		}

		try {
			$added_sz = zs_fleet_bk_tar_append_file( $gz, $abs, $rel );
		} catch ( Throwable $e ) {
			zs_fleet_bk_gzip_abort( $gz );
			return new WP_Error( 'bk_tar_write', $e->getMessage() );
		}
		$entries++;
		$raw_est += $added_sz + 1024;

		if ( $gz['bytes'] >= $part_target_bytes ) {
			$cl = $close_and_encrypt();
			if ( is_wp_error( $cl ) ) {
				return $cl;
			}
			$opened = $open_part();
			if ( is_wp_error( $opened ) ) {
				return $opened;
			}
		}
	}

	$cl = $close_and_encrypt();
	if ( is_wp_error( $cl ) ) {
		return $cl;
	}
	return $parts;
}

/* ──────────────────────────────────────────────────────────────────────────
 * WORDPRESS RUNTIME & UPLOAD PIPELINE
 * ────────────────────────────────────────────────────────────────────────── */

function zs_fleet_bk_configured() {
	if ( ! extension_loaded( 'sodium' ) ) {
		return false;
	}
	$pks = defined( 'ZS_FLEET_BACKUP_PUBKEYS' ) ? ZS_FLEET_BACKUP_PUBKEYS : '';
	if ( empty( $pks ) ) {
		return false;
	}
	if ( ! function_exists( 'zs_fleet_ue_enrolled' ) || ! zs_fleet_ue_enrolled() ) {
		return false;
	}
	return ! is_wp_error( zs_fleet_age_parse_recipients( $pks ) );
}

function zs_fleet_bk_staging_root() {
	$sys_tmp  = rtrim( sys_get_temp_dir(), '/\\' );
	$wpc      = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '';
	$doc_root = isset( $_SERVER['DOCUMENT_ROOT'] ) ? (string) $_SERVER['DOCUMENT_ROOT'] : '';

	if ( ! zs_fleet_bk_is_outside_webroot( $sys_tmp, ABSPATH, $wpc, $doc_root ) ) {
		return new WP_Error( 'bk_unsafe_tmp', 'system temp directory is inside webroot' );
	}

	$uid  = function_exists( 'posix_geteuid' ) ? (string) posix_geteuid() : 'u';
	$base = $sys_tmp . '/zs-fleet-backup-' . $uid . '-' . substr( hash( 'sha256', (string) ABSPATH ), 0, 12 );

	if ( is_link( $base ) ) {
		return new WP_Error( 'bk_unsafe_tmp', 'temp directory cannot be a symlink' );
	}
	$old_umask = umask( 0077 );
	try {
		if ( ! is_dir( $base ) && ! @mkdir( $base, 0700, true ) ) {
			return new WP_Error( 'bk_tmp_mkdir', 'could not create temp backup directory' );
		}
		@chmod( $base, 0700 );
	} finally {
		umask( $old_umask );
	}

	clearstatcache( true, $base );
	if ( ! is_dir( $base ) || is_link( $base ) ) {
		return new WP_Error( 'bk_unsafe_tmp', 'temp directory invalid after create' );
	}
	if ( function_exists( 'posix_geteuid' ) && @fileowner( $base ) !== posix_geteuid() ) {
		return new WP_Error( 'bk_unsafe_tmp', 'temp directory is not owned by current user' );
	}
	$perms = @fileperms( $base );
	if ( $perms === false || ( $perms & 0077 ) !== 0 ) {
		return new WP_Error( 'bk_unsafe_tmp', 'temp directory permissions are not 0700' );
	}
	if ( ! zs_fleet_bk_is_outside_webroot( $base, ABSPATH, $wpc, $doc_root ) ) {
		return new WP_Error( 'bk_unsafe_tmp', 'resolved temp directory is inside webroot' );
	}
	return $base;
}

/**
 * Dump the site's WordPress database tables using pure PHP $wpdb into a checked gzip SQL file.
 */
function zs_fleet_bk_dump_db( $out_gz_path ) {
	global $wpdb;
	if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
		return new WP_Error( 'bk_no_wpdb', 'wpdb unavailable' );
	}

	$check_db_err = function ( $step ) use ( $wpdb ) {
		if ( ! empty( $wpdb->last_error ) ) {
			throw new RuntimeException( "DB error during {$step}: " . $wpdb->last_error );
		}
	};

	$escape_str = function ( $val ) use ( $wpdb ) {
		$esc = $wpdb->_real_escape( (string) $val );
		if ( method_exists( $wpdb, 'remove_placeholder_escape' ) ) {
			$esc = $wpdb->remove_placeholder_escape( $esc );
		}
		return $esc;
	};

	$gz          = null;
	$exact_tx    = false;
	$in_tx       = false;
	$conn_start  = null;
	$orig_tz     = null;
	$tz_changed  = false;
	$tables_done = 0;

	try {
		$gz      = zs_fleet_bk_gzip_open( $out_gz_path, 6 );
		$charset = ( ! empty( $wpdb->charset ) && preg_match( '/^[a-z0-9_]+$/i', (string) $wpdb->charset ) )
			? (string) $wpdb->charset
			: 'utf8mb4';
		zs_fleet_bk_gzip_write(
			$gz,
			"-- Zerø Fleet DB Snapshot\n-- Generated UTC: " . gmdate( 'c' ) . "\n" .
			"SET NAMES {$charset};\n" .
			"SET TIME_ZONE='+00:00';\n" .
			"SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n" .
			"SET FOREIGN_KEY_CHECKS=0;\n\n"
		);

		// Capture connection ID and original session time_zone BEFORE switching to UTC.
		$wpdb->last_error = '';
		$conn_start       = $wpdb->get_var( 'SELECT CONNECTION_ID()' );
		$check_db_err( 'SELECT CONNECTION_ID' );
		if ( $conn_start === null || $conn_start === '' ) {
			throw new RuntimeException( 'SELECT CONNECTION_ID() returned empty' );
		}
		$orig_tz = $wpdb->get_var( 'SELECT @@SESSION.time_zone' );
		$check_db_err( 'SELECT @@SESSION.time_zone' );
		if ( $wpdb->query( "SET SESSION time_zone = '+00:00'" ) === false ) {
			$check_db_err( 'SET SESSION time_zone' );
			throw new RuntimeException( 'could not set session time_zone to UTC' );
		}
		$check_db_err( 'SET SESSION time_zone' );
		$tz_changed = true;

		// Start consistent repeatable-read snapshot; abort loudly on any DB/connection error.
		$iso_ok = $wpdb->query( 'SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ' );
		$check_db_err( 'SET SESSION TRANSACTION ISOLATION LEVEL' );
		if ( $iso_ok === false ) {
			throw new RuntimeException( 'SET SESSION TRANSACTION ISOLATION LEVEL failed' );
		}
		$tx_ok = $wpdb->query( 'START TRANSACTION WITH CONSISTENT SNAPSHOT' );
		$check_db_err( 'START TRANSACTION WITH CONSISTENT SNAPSHOT' );
		if ( $tx_ok === false ) {
			throw new RuntimeException( 'START TRANSACTION WITH CONSISTENT SNAPSHOT failed' );
		}
		$in_tx    = true;
		$exact_tx = true;

		$all_tables = $wpdb->get_col( "SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'" );
		$check_db_err( 'SHOW FULL TABLES' );
		if ( ! is_array( $all_tables ) || empty( $all_tables ) ) {
			throw new RuntimeException( 'no database tables found' );
		}

		$prefix = isset( $wpdb->base_prefix ) && is_string( $wpdb->base_prefix ) && $wpdb->base_prefix !== ''
			? $wpdb->base_prefix
			: ( isset( $wpdb->prefix ) && is_string( $wpdb->prefix ) ? $wpdb->prefix : '' );
		$tables = array();
		foreach ( $all_tables as $t ) {
			if ( $prefix === '' || strpos( (string) $t, $prefix ) === 0 ) {
				$tables[] = (string) $t;
			}
		}
		if ( empty( $tables ) ) {
			throw new RuntimeException( 'no tables matched prefix: ' . $prefix );
		}

		foreach ( $tables as $table ) {
			$esc_tbl = '`' . str_replace( '`', '``', $table ) . '`';
			if ( $exact_tx ) {
				$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $table ) ), ARRAY_A );
				$check_db_err( "SHOW TABLE STATUS {$table}" );
				if ( is_array( $status ) && isset( $status['Engine'] ) && strcasecmp( (string) $status['Engine'], 'InnoDB' ) !== 0 ) {
					$exact_tx = false;
				}
			}

			$create = $wpdb->get_row( "SHOW CREATE TABLE {$esc_tbl}", ARRAY_N );
			$check_db_err( "SHOW CREATE TABLE {$table}" );
			if ( ! is_array( $create ) || ! isset( $create[1] ) ) {
				throw new RuntimeException( 'SHOW CREATE TABLE failed for ' . $table );
			}
			zs_fleet_bk_gzip_write( $gz, "DROP TABLE IF EXISTS {$esc_tbl};\n" . $create[1] . ";\n\n" );

			$cols = $wpdb->get_results( "SHOW COLUMNS FROM {$esc_tbl}", ARRAY_A );
			$check_db_err( "SHOW COLUMNS {$table}" );
			if ( ! is_array( $cols ) || empty( $cols ) ) {
				throw new RuntimeException( 'SHOW COLUMNS returned empty for ' . $table );
			}

			$select_cols = array();
			$bit_cols    = array();
			$blob_cols   = array();
			$pk_cols     = array();
			$pk_numeric  = false;

			foreach ( $cols as $c ) {
				$field = (string) ( $c['Field'] ?? '' );
				$type  = strtolower( (string) ( $c['Type'] ?? '' ) );
				$extra = strtoupper( (string) ( $c['Extra'] ?? '' ) );

				// Always collect ALL PK columns BEFORE skipping generated columns so composite
				// PKs are never mis-classified as a single-column numeric PK.
				if ( strtoupper( (string) ( $c['Key'] ?? '' ) ) === 'PRI' ) {
					$pk_cols[] = $field;
					if ( preg_match( '/^(?:tiny|small|medium|big)?int\b/i', $type ) === 1 ) {
						$pk_numeric = true;
					}
				}
				// Skip ONLY real generated columns (VIRTUAL / STORED / PERSISTENT).
				// Must NOT match MySQL 8 `DEFAULT_GENERATED` on ordinary TIMESTAMP/DATETIME columns!
				if ( preg_match( '/\b(?:VIRTUAL|STORED|PERSISTENT)\b/i', $extra ) === 1 ) {
					continue;
				}
				$select_cols[] = $field;
				if ( preg_match( '/^bit(?:\(|$)/i', $type ) === 1 ) {
					$bit_cols[ $field ] = true;
				} elseif ( preg_match( '/^(?:tiny|medium|long)?blob\b|^(?:var)?binary\b/i', $type ) === 1 ) {
					$blob_cols[ $field ] = true;
				}
			}

			if ( empty( $select_cols ) ) {
				$tables_done++;
				continue;
			}

			$col_quoted   = array();
			$select_exprs = array();
			foreach ( $select_cols as $c ) {
				$q              = '`' . str_replace( '`', '``', $c ) . '`';
				$col_quoted[]   = $q;
				// Select BIT columns via CAST(... AS UNSIGNED) so mysqlnd and libmysqlclient
				// both return unambiguous unsigned decimal strings (never raw bytes vs ASCII).
				$select_exprs[] = isset( $bit_cols[ $c ] ) ? "CAST({$q} AS UNSIGNED) AS {$q}" : $q;
			}
			$col_list_sql    = implode( ',', $col_quoted );
			$select_list_sql = implode( ',', $select_exprs );
			$single_pk       = ( count( $pk_cols ) === 1 && $pk_numeric && in_array( $pk_cols[0], $select_cols, true ) && ! isset( $bit_cols[ $pk_cols[0] ] ) && ! isset( $blob_cols[ $pk_cols[0] ] ) )
				? $pk_cols[0]
				: null;
			$order_all_pk = '';
			if ( ! empty( $pk_cols ) ) {
				$order_all_pk = ' ORDER BY ' . implode(
					', ',
					array_map(
						function ( $c ) {
							return '`' . str_replace( '`', '``', $c ) . '` ASC';
						},
						$pk_cols
					)
				);
			}

			$last_pk = null;
			$offset  = 0;

			while ( true ) {
				if ( $single_pk !== null ) {
					$pk_q = '`' . str_replace( '`', '``', $single_pk ) . '`';
					$sql  = ( $last_pk === null )
						? sprintf( 'SELECT %s FROM %s ORDER BY %s ASC LIMIT %d', $select_list_sql, $esc_tbl, $pk_q, ZS_FLEET_BK_SQL_BATCH )
						: sprintf( 'SELECT %s FROM %s WHERE %s > %s ORDER BY %s ASC LIMIT %d', $select_list_sql, $esc_tbl, $pk_q, $last_pk, $pk_q, ZS_FLEET_BK_SQL_BATCH );
				} else {
					$sql = sprintf( 'SELECT %s FROM %s%s LIMIT %d OFFSET %d', $select_list_sql, $esc_tbl, $order_all_pk, ZS_FLEET_BK_SQL_BATCH, $offset );
				}

				$rows = $wpdb->get_results( $sql, ARRAY_A );
				$check_db_err( "SELECT {$table}" );
				if ( ! is_array( $rows ) || empty( $rows ) ) {
					break;
				}

				$buf_rows  = array();
				$buf_bytes = 0;
				$flush_buf = function () use ( &$buf_rows, &$buf_bytes, &$gz, $esc_tbl, $col_list_sql ) {
					if ( empty( $buf_rows ) ) {
						return;
					}
					zs_fleet_bk_gzip_write( $gz, "INSERT INTO {$esc_tbl} ({$col_list_sql}) VALUES\n" . implode( ",\n", $buf_rows ) . ";\n" );
					$buf_rows  = array();
					$buf_bytes = 0;
				};

				foreach ( $rows as $r ) {
					$vals = array();
					foreach ( $select_cols as $col ) {
						$v = array_key_exists( $col, $r ) ? $r[ $col ] : null;
						if ( $v === null ) {
							$vals[] = 'NULL';
						} elseif ( isset( $bit_cols[ $col ] ) ) {
							$vs = (string) $v;
							if ( $vs === '' ) {
								$vals[] = '0';
							} elseif ( ctype_digit( $vs ) ) {
								$vals[] = $vs;
							} else {
								throw new RuntimeException( "unexpected non-numeric BIT value in {$table}.{$col}" );
							}
						} elseif ( isset( $blob_cols[ $col ] ) ) {
							$vs     = (string) $v;
							$vals[] = ( $vs === '' ) ? "''" : ( '0x' . bin2hex( $vs ) );
						} else {
							$vals[] = "'" . $escape_str( $v ) . "'";
						}
					}
					$tuple       = '(' . implode( ',', $vals ) . ')';
					$tuple_bytes = strlen( $tuple ) + 2;
					if ( ! empty( $buf_rows ) && ( $buf_bytes + $tuple_bytes ) > ZS_FLEET_BK_INSERT_MAX_B ) {
						$flush_buf();
					}
					$buf_rows[] = $tuple;
					$buf_bytes += $tuple_bytes;

					if ( $single_pk !== null && isset( $r[ $single_pk ] ) && preg_match( '/^-?\d+$/', (string) $r[ $single_pk ] ) === 1 ) {
						$last_pk = (string) $r[ $single_pk ];
					}
				}
				$flush_buf();

				if ( count( $rows ) < ZS_FLEET_BK_SQL_BATCH ) {
					break;
				}
				if ( $single_pk === null ) {
					$offset += ZS_FLEET_BK_SQL_BATCH;
				}
			}
			zs_fleet_bk_gzip_write( $gz, "\n" );
			$tables_done++;
		}

		$conn_end = $wpdb->get_var( 'SELECT CONNECTION_ID()' );
		$check_db_err( 'CONNECTION_ID end check' );
		if ( (string) $conn_end !== (string) $conn_start ) {
			throw new RuntimeException( 'database reconnected mid-dump (snapshot consistency lost)' );
		}

		zs_fleet_bk_gzip_write( $gz, "SET FOREIGN_KEY_CHECKS=1;\n" );
		zs_fleet_bk_gzip_close( $gz );

		if ( $in_tx ) {
			$wpdb->query( 'COMMIT' );
			$in_tx = false;
		}
	} catch ( Throwable $e ) {
		if ( $in_tx ) {
			$wpdb->query( 'ROLLBACK' );
			$in_tx = false;
		}
		zs_fleet_bk_gzip_abort( $gz );
		return new WP_Error( 'bk_db_dump', $e->getMessage() );
	} finally {
		if ( $tz_changed && is_string( $orig_tz ) && $orig_tz !== '' ) {
			$prev_sup = $wpdb->suppress_errors( true );
			$wpdb->query( "SET SESSION time_zone = '" . $escape_str( $orig_tz ) . "'" );
			$wpdb->suppress_errors( $prev_sup );
		}
	}

	return array(
		'path'         => $out_gz_path,
		'exact_tx'     => $exact_tx,
		'tables'       => $tables_done,
		'table_prefix' => $prefix,
	);
}

/**
 * Recursively scan a directory without SPL CATCH_GET_CHILD so unreadable/non-searchable
 * subdirectories (including 0400) and un-stat-able entries are always warned and recorded
 * in `$skipped_dirs`, never silently dropped or falsely marked deleted.
 */
function zs_fleet_bk_walk_dir( $dir_abs, $content_real, &$map, &$abs_map, &$warnings, &$skipped_dirs ) {
	$entries = @scandir( $dir_abs );
	if ( ! is_array( $entries ) ) {
		$sub            = ltrim( substr( $dir_abs, strlen( $content_real ) ), '/' );
		$rel            = $sub === '' ? 'wp-content' : ( 'wp-content/' . $sub );
		$warnings[]     = 'skipped unreadable directory: ' . $rel;
		$skipped_dirs[] = $rel;
		return;
	}
	foreach ( $entries as $entry ) {
		if ( $entry === '.' || $entry === '..' ) {
			continue;
		}
		$abs = $dir_abs . '/' . $entry;
		$sub = ltrim( substr( $abs, strlen( $content_real ) ), '/' );
		$rel = 'wp-content/' . $sub;

		if ( is_link( $abs ) ) {
			$warnings[]     = 'skipped symlink: ' . $rel;
			$skipped_dirs[] = $rel;
			continue;
		}
		$st = @lstat( $abs );
		if ( ! is_array( $st ) ) {
			$warnings[]     = 'skipped unstatable entry: ' . $rel;
			$skipped_dirs[] = $rel;
			continue;
		}
		$mode = (int) ( $st['mode'] ?? 0 ) & 0170000;
		if ( $mode === 0040000 ) { // directory
			if ( zs_fleet_bk_should_exclude( $rel . '/' ) ) {
				continue;
			}
			if ( ! is_readable( $abs ) || ! is_executable( $abs ) ) {
				$warnings[]     = 'skipped unreadable/unsearchable directory: ' . $rel;
				$skipped_dirs[] = $rel;
				continue;
			}
			zs_fleet_bk_walk_dir( $abs, $content_real, $map, $abs_map, $warnings, $skipped_dirs );
			continue;
		}
		if ( $mode !== 0100000 ) { // not a regular file (FIFO, socket, device)
			$warnings[]     = 'skipped non-regular entry: ' . $rel;
			$skipped_dirs[] = $rel;
			continue;
		}
		if ( zs_fleet_bk_should_exclude( $rel ) ) {
			continue;
		}
		if ( ! is_readable( $abs ) ) {
			$warnings[]     = 'skipped unreadable file: ' . $rel;
			$skipped_dirs[] = $rel;
			continue;
		}
		$map[ $rel ]     = array( (int) $st['size'], (int) $st['mtime'] );
		$abs_map[ $rel ] = $abs;
	}
}

/**
 * Scan wp-config.php (mirroring wp-load.php parent fallback rules) + WP_CONTENT_DIR.
 * Fails with WP_Error if wp-config.php or WP_CONTENT_DIR is missing, unreadable, or a symlink.
 * Tracks `$skipped_dirs` so unreadable subdirectories never trigger false deletions.
 */
function zs_fleet_bk_scan_files( $root_dir, $wp_content_dir = '' ) {
	$root_dir    = rtrim( str_replace( '\\', '/', $root_dir ), '/' );
	$content_dir = $wp_content_dir !== ''
		? rtrim( str_replace( '\\', '/', $wp_content_dir ), '/' )
		: ( $root_dir . '/wp-content' );

	$map          = array();
	$abs_map      = array();
	$warnings     = array();
	$skipped_dirs = array();

	// Mirror wp-load.php: never fall back to a parent wp-config.php if a local wp-config.php
	// exists (even if symlinked or unreadable) or if parent contains wp-settings.php.
	$local_cfg  = $root_dir . '/wp-config.php';
	$parent_dir = dirname( $root_dir );
	$parent_cfg = $parent_dir . '/wp-config.php';
	$cfg_path   = null;
	if ( file_exists( $local_cfg ) || is_link( $local_cfg ) ) {
		if ( is_link( $local_cfg ) || ! is_file( $local_cfg ) || ! is_readable( $local_cfg ) ) {
			return new WP_Error( 'bk_invalid_wp_config', 'local wp-config.php is a symlink or unreadable' );
		}
		$cfg_path = $local_cfg;
	} elseif ( ( file_exists( $parent_cfg ) || is_link( $parent_cfg ) ) && ! file_exists( $parent_dir . '/wp-settings.php' ) ) {
		if ( is_link( $parent_cfg ) || ! is_file( $parent_cfg ) || ! is_readable( $parent_cfg ) ) {
			return new WP_Error( 'bk_invalid_wp_config', 'parent wp-config.php is a symlink or unreadable' );
		}
		$cfg_path = $parent_cfg;
	}
	if ( $cfg_path === null ) {
		return new WP_Error( 'bk_missing_wp_config', 'wp-config.php not found or unreadable' );
	}
	$st_cfg = @stat( $cfg_path );
	if ( ! is_array( $st_cfg ) ) {
		return new WP_Error( 'bk_missing_wp_config', 'could not stat wp-config.php' );
	}
	$map['wp-config.php']     = array( (int) $st_cfg['size'], (int) $st_cfg['mtime'] );
	$abs_map['wp-config.php'] = $cfg_path;

	if ( is_link( $content_dir ) ) {
		return new WP_Error( 'bk_symlink_content', 'WP_CONTENT_DIR cannot be a symlink' );
	}
	if ( ! is_dir( $content_dir ) || ! is_readable( $content_dir ) || ! is_executable( $content_dir ) ) {
		return new WP_Error( 'bk_missing_content', 'WP_CONTENT_DIR missing or unreadable' );
	}

	$content_real = realpath( $content_dir );
	if ( $content_real === false ) {
		return new WP_Error( 'bk_missing_content', 'could not resolve WP_CONTENT_DIR' );
	}
	$content_real = rtrim( str_replace( '\\', '/', $content_real ), '/' );

	zs_fleet_bk_walk_dir( $content_real, $content_real, $map, $abs_map, $warnings, $skipped_dirs );
	return array(
		'map'          => $map,
		'abs'          => $abs_map,
		'warnings'     => $warnings,
		'skipped_dirs' => $skipped_dirs,
	);
}

function zs_fleet_bk_api_post( $path, $payload, $timeout = 30 ) {
	$url  = rtrim( ZS_FLEET_UE_CONTROL_URL, '/' ) . $path;
	$resp = wp_remote_post(
		$url,
		array(
			'timeout' => $timeout,
			'headers' => array(
				'Content-Type'    => 'application/json',
				'X-ZS-Site-Token' => ZS_FLEET_UE_SITE_TOKEN,
				'User-Agent'      => 'zs-fleet-backup/' . ( defined( 'ZS_FLEET_VERSION' ) ? ZS_FLEET_VERSION : '0.5.0' ),
			),
			'body'    => wp_json_encode( $payload ),
		)
	);
	if ( is_wp_error( $resp ) ) {
		return array( 'code' => 0, 'data' => array( 'error' => $resp->get_error_message() ) );
	}
	$code = (int) wp_remote_retrieve_response_code( $resp );
	$raw  = (string) wp_remote_retrieve_body( $resp );
	$data = json_decode( $raw, true );
	return array(
		'code' => $code,
		'data' => is_array( $data ) ? $data : array( 'raw' => substr( $raw, 0, 300 ) ),
	);
}

function zs_fleet_bk_put_presigned( $url, $headers, $file_path ) {
	$size = @filesize( $file_path );
	if ( $size === false ) {
		return new WP_Error( 'bk_put_io', 'missing encrypted part file' );
	}

	if ( function_exists( 'curl_init' ) && ! defined( 'ZS_FLEET_BK_FORCE_WP_HTTP' ) ) {
		$fp = @fopen( $file_path, 'rb' );
		if ( ! $fp ) {
			return new WP_Error( 'bk_put_io', 'could not open part for curl PUT' );
		}
		$hdr_list = array( 'Expect:' );
		foreach ( $headers as $k => $v ) {
			$hdr_list[] = $k . ': ' . $v;
		}
		$ch = curl_init( $url );
		curl_setopt_array(
			$ch,
			array(
				CURLOPT_UPLOAD         => true,
				CURLOPT_INFILE         => $fp,
				CURLOPT_INFILESIZE     => $size,
				CURLOPT_HTTPHEADER     => $hdr_list,
				CURLOPT_RETURNTRANSFER => true,
				CURLOPT_FOLLOWLOCATION => false,
				CURLOPT_CONNECTTIMEOUT => 15,
				CURLOPT_TIMEOUT        => 180,
			)
		);
		$body = curl_exec( $ch );
		$err  = curl_error( $ch );
		$code = (int) curl_getinfo( $ch, CURLINFO_HTTP_CODE );
		unset( $ch );
		fclose( $fp );
		if ( $body === false ) {
			return new WP_Error( 'bk_put_net', 'curl PUT failed: ' . $err );
		}
		if ( $code >= 200 && $code < 300 ) {
			return array( 'code' => $code );
		}
		return new WP_Error( 'bk_put_http', 'S3 PUT rejected HTTP ' . $code . ': ' . substr( (string) $body, 0, 200 ), array( 'status' => $code ) );
	}

	$blob = @file_get_contents( $file_path );
	if ( $blob === false ) {
		return new WP_Error( 'bk_put_io', 'could not read encrypted part' );
	}
	$resp = wp_remote_request(
		$url,
		array(
			'method'      => 'PUT',
			'timeout'     => 180,
			'redirection' => 0,
			'headers'     => $headers,
			'body'        => $blob,
		)
	);
	if ( is_wp_error( $resp ) ) {
		return $resp;
	}
	$code = (int) wp_remote_retrieve_response_code( $resp );
	if ( $code >= 200 && $code < 300 ) {
		return array( 'code' => $code );
	}
	return new WP_Error( 'bk_put_http', 'S3 PUT rejected HTTP ' . $code, array( 'status' => $code ) );
}

/**
 * Execute an end-to-end encrypted backup (`db` or `full`) and verify it via fleet-control.
 */
function zs_fleet_bk_run( $scope = 'db', $trigger = 'manual' ) {
	if ( $scope !== 'db' && $scope !== 'full' ) {
		return new WP_Error( 'bk_bad_scope', 'scope must be db or full' );
	}
	if ( ! zs_fleet_bk_configured() ) {
		return new WP_Error( 'bk_not_configured', 'ZS_FLEET_BACKUP_PUBKEYS, ext-sodium, or enrollment missing' );
	}
	if ( function_exists( 'zs_fleet_ue_raise_limits' ) ) {
		zs_fleet_ue_raise_limits();
	}

	$staging = zs_fleet_bk_staging_root();
	if ( is_wp_error( $staging ) ) {
		return $staging;
	}

	$lock_path = $staging . '/backup.lock';
	$lock_fp   = @fopen( $lock_path, 'cb' );
	if ( ! $lock_fp || ! flock( $lock_fp, LOCK_EX | LOCK_NB ) ) {
		if ( $lock_fp ) {
			fclose( $lock_fp );
		}
		return new WP_Error( 'bk_locked', 'another backup is already running' );
	}
	@chmod( $lock_path, 0600 );

	// Under the exclusive lock, sweep any stale snapshot dirs left behind by a killed process.
	foreach ( scandir( $staging ) ?: array() as $entry ) {
		if ( $entry === '.' || $entry === '..' || $entry === 'backup.lock' ) {
			continue;
		}
		$p = $staging . '/' . $entry;
		if ( is_dir( $p ) && ! is_link( $p ) ) {
			zs_fleet_bk_rrmdir( $p );
		}
	}

	$snapshot_id = zs_fleet_bk_new_snapshot_id( $trigger === 'pre-update' ? 'pre' : 'bk' );
	$gen_id      = zs_fleet_bk_generation_id();
	$work_dir    = $staging . '/' . $snapshot_id;
	$old_umask   = umask( 0077 );
	$mk_ok       = @mkdir( $work_dir, 0700, true );
	umask( $old_umask );
	if ( ! $mk_ok ) {
		flock( $lock_fp, LOCK_UN );
		fclose( $lock_fp );
		return new WP_Error( 'bk_work_mkdir', 'could not create snapshot work dir' );
	}

	$cleaned = false;
	$cleanup = function () use ( &$cleaned, $work_dir, $lock_fp ) {
		if ( $cleaned ) {
			return;
		}
		$cleaned = true;
		zs_fleet_bk_rrmdir( $work_dir );
		if ( is_resource( $lock_fp ) ) {
			flock( $lock_fp, LOCK_UN );
			fclose( $lock_fp );
		}
	};
	register_shutdown_function( $cleanup );

	$site   = function_exists( 'zs_fleet_ue_normalize_site' )
		? zs_fleet_ue_normalize_site( wp_parse_url( home_url(), PHP_URL_HOST ) )
		: strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	$run_id = 0;

	$fail_run = function ( $err_code, $err_msg ) use ( $site, &$run_id ) {
		if ( $run_id > 0 ) {
			zs_fleet_bk_api_post(
				'/v1/backup/complete',
				array(
					'site'   => $site,
					'run_id' => $run_id,
					'status' => 'failed',
					'error'  => substr( (string) $err_msg, 0, 380 ),
				),
				20
			);
			$run_id = 0;
		}
		return new WP_Error( $err_code, $err_msg );
	};

	try {
		// 1. Register run with fleet-control and learn server part/quota limits.
		$start = zs_fleet_bk_api_post(
			'/v1/backup/start',
			array(
				'site'          => $site,
				'scope'         => $scope,
				'snapshot_id'   => $snapshot_id,
				'generation_id' => $gen_id,
			),
			30
		);
		if ( $start['code'] !== 200 || empty( $start['data']['run_id'] ) ) {
			$msg = isset( $start['data']['error'] ) ? $start['data']['error'] : ( 'HTTP ' . $start['code'] );
			return new WP_Error( 'bk_start_fail', 'backup start failed: ' . $msg );
		}
		$run_id      = (int) $start['data']['run_id'];
		$max_part    = max( 1048576, (int) ( $start['data']['max_part_bytes'] ?? 16777216 ) );
		$max_parts   = max( 10, (int) ( $start['data']['max_parts'] ?? 500 ) );
		$headroom    = max( 65536, (int) ceil( $max_part * 0.05 ) );
		$cfg_part    = max( 524288, (int) ZS_FLEET_BACKUP_PART_BYTES ); // enforce >= 512 KiB floor
		$part_target = min( $cfg_part, max( 524288, $max_part - $headroom ) );

		// Guard free disk space on staging volume before writing plaintext SQL/tarballs.
		$free_bytes = @disk_free_space( $staging );
		$min_free   = max( 33554432, 3 * $part_target );
		if ( is_float( $free_bytes ) && $free_bytes < $min_free ) {
			return $fail_run( 'bk_low_disk', 'insufficient free temp space (' . (int) ( $free_bytes / 1048576 ) . ' MiB free)' );
		}

		$recipients     = ZS_FLEET_BACKUP_PUBKEYS;
		$manifest_parts = array();
		$uploaded_count = 0;

		$upload_part = function ( $p ) use ( $site, $run_id, $max_parts, &$uploaded_count ) {
			if ( ( $uploaded_count + 2 ) > $max_parts ) {
				@unlink( $p['path'] );
				return new WP_Error( 'bk_too_many_parts', 'snapshot exceeds max_parts (' . $max_parts . ')' );
			}
			$up = zs_fleet_bk_presign_and_upload( $site, $run_id, $p['name'], $p['path'], $p['bytes'], $p['sha256'] );
			@unlink( $p['path'] );
			if ( is_wp_error( $up ) ) {
				return $up;
			}
			$uploaded_count++;
			$entry = array(
				'name'         => $p['name'],
				'object_key'   => $up['object_key'],
				'bytes'        => $p['bytes'],
				'sha256'       => $p['sha256'],
				'plain_bytes'  => $p['plain_bytes'],
				'plain_sha256' => $p['plain_sha256'],
			);
			if ( isset( $p['split_group'] ) ) {
				$entry['split_group'] = $p['split_group'];
			}
			return $entry;
		};

		// 2. Dump, encrypt, and stream-upload DB parts (must produce >= 1 DB part).
		$db_gz  = $work_dir . '/db.sql.gz';
		$db_res = zs_fleet_bk_dump_db( $db_gz );
		if ( is_wp_error( $db_res ) ) {
			return $fail_run( $db_res->get_error_code(), $db_res->get_error_message() );
		}
		$db_parts = zs_fleet_bk_split_and_encrypt_file( $db_gz, 'db-001', '.sql.gz.age', $work_dir, $recipients, $part_target, $upload_part );
		@unlink( $db_gz );
		if ( is_wp_error( $db_parts ) ) {
			return $fail_run( $db_parts->get_error_code(), $db_parts->get_error_message() );
		}
		if ( empty( $db_parts ) ) {
			return $fail_run( 'bk_empty_db', 'DB encryption produced 0 parts' );
		}
		$manifest_parts = array_merge( $manifest_parts, $db_parts );

		// 3. For `full` backups, scan WP_CONTENT_DIR + wp-config.php and stream-upload generational diff.
		$files_meta    = null;
		$new_file_map  = null;
		$new_depth     = 1;
		$warnings      = array();
		$skipped_files = array();
		if ( $scope === 'full' ) {
			$wpc     = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '';
			$scanned = zs_fleet_bk_scan_files( ABSPATH, $wpc );
			if ( is_wp_error( $scanned ) ) {
				return $fail_run( $scanned->get_error_code(), $scanned->get_error_message() );
			}
			$new_file_map = $scanned['map'];
			$warnings     = $scanned['warnings'];
			$prev_state   = get_option( ZS_FLEET_BK_OPT_FILE_INDEX, null );
			$diff         = zs_fleet_bk_compute_file_diff( $new_file_map, $prev_state, $gen_id, $scanned['skipped_dirs'] );
			$new_depth    = (int) $diff['chain_depth'];
			$file_parts   = zs_fleet_bk_pack_and_encrypt_files(
				$scanned['abs'],
				$diff['changed'],
				$work_dir,
				$recipients,
				$part_target,
				$upload_part,
				$warnings,
				$skipped_files
			);
			if ( is_wp_error( $file_parts ) ) {
				return $fail_run( $file_parts->get_error_code(), $file_parts->get_error_message() );
			}
			// Preserve prior index entries under temporarily unreadable dirs so a future genuine
			// deletion is still detected once permissions recover; never mark files skipped during
			// packing as newly archived (restore prior metadata if it existed, else omit).
			$prev_files = ( $diff['mode'] === 'incremental' && is_array( $prev_state ) && is_array( $prev_state['files'] ?? null ) )
				? $prev_state['files']
				: array();
			if ( ! empty( $prev_files ) && ! empty( $scanned['skipped_dirs'] ) ) {
				foreach ( $prev_files as $p_rel => $p_meta ) {
					if ( isset( $new_file_map[ $p_rel ] ) ) {
						continue;
					}
					foreach ( $scanned['skipped_dirs'] as $sk_dir ) {
						$sk_dir = rtrim( (string) $sk_dir, '/' );
						if ( $sk_dir !== '' && ( $p_rel === $sk_dir || strpos( $p_rel, $sk_dir . '/' ) === 0 ) ) {
							$new_file_map[ $p_rel ] = $p_meta;
							break;
						}
					}
				}
			}
			foreach ( $skipped_files as $sk ) {
				if ( isset( $prev_files[ $sk ] ) ) {
					$new_file_map[ $sk ] = $prev_files[ $sk ];
				} else {
					unset( $new_file_map[ $sk ] );
				}
			}
			$manifest_parts = array_merge( $manifest_parts, $file_parts );
			$files_meta     = array(
				'mode'               => $diff['mode'],
				'chain_depth'        => $new_depth,
				'parent_snapshot_id' => $diff['parent_snapshot_id'],
				'changed_count'      => count( $diff['changed'] ) - count( $skipped_files ),
				'deleted'            => $diff['deleted'],
				'warnings'           => array_slice( $warnings, 0, 50 ),
			);
		}

		// 4. Build, encrypt, and upload manifest.json.age (checked write).
		$manifest_obj = array(
			'version'        => 1,
			'site'           => $site,
			'scope'          => $scope,
			'trigger'        => $trigger,
			'snapshot_id'    => $snapshot_id,
			'generation_id'  => $gen_id,
			'created_at'     => gmdate( 'c' ),
			'engine_version' => defined( 'ZS_FLEET_VERSION' ) ? ZS_FLEET_VERSION : 'unknown',
			'exact_tx'       => (bool) $db_res['exact_tx'],
			'tables_count'   => (int) $db_res['tables'],
			'table_prefix'   => (string) ( $db_res['table_prefix'] ?? '' ),
			'files'          => $files_meta,
			'parts'          => $manifest_parts,
		);
		$man_json = wp_json_encode( $manifest_obj, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT );
		if ( ! is_string( $man_json ) || $man_json === '' ) {
			return $fail_run( 'bk_manifest_encode', 'could not JSON-encode backup manifest' );
		}
		$man_plain = $work_dir . '/manifest.json';
		$man_age   = $work_dir . '/manifest.json.age';
		if ( @file_put_contents( $man_plain, $man_json ) !== strlen( $man_json ) ) {
			@unlink( $man_plain );
			return $fail_run( 'bk_manifest_io', 'short write on manifest.json' );
		}
		@chmod( $man_plain, 0600 );
		$man_enc = zs_fleet_age_encrypt_file( $man_plain, $man_age, $recipients );
		@unlink( $man_plain );
		if ( is_wp_error( $man_enc ) ) {
			return $fail_run( $man_enc->get_error_code(), $man_enc->get_error_message() );
		}
		$man_up = zs_fleet_bk_presign_and_upload( $site, $run_id, 'manifest.json.age', $man_age, $man_enc['bytes'], $man_enc['sha256'] );
		@unlink( $man_age );
		if ( is_wp_error( $man_up ) ) {
			return $fail_run( $man_up->get_error_code(), $man_up->get_error_message() );
		}

		// 5. Ask fleet-control to verify every uploaded object in B2/R2.
		// Retry on network error (0) or any 5xx; treat 409 "already verified" on retry as idempotent success.
		$comp        = null;
		$verified_ok = false;
		for ( $attempt = 1; $attempt <= 3; $attempt++ ) {
			$comp = zs_fleet_bk_api_post(
				'/v1/backup/complete',
				array(
					'site'         => $site,
					'run_id'       => $run_id,
					'manifest_key' => $man_up['object_key'],
					'exact_tx'     => (bool) $db_res['exact_tx'],
				),
				45
			);
			if ( $comp['code'] === 200 && ! empty( $comp['data']['ok'] ) ) {
				$verified_ok = true;
				break;
			}
			if ( $attempt > 1 && $comp['code'] === 409 && isset( $comp['data']['error'] ) && stripos( (string) $comp['data']['error'], 'already verified' ) !== false ) {
				$verified_ok = true;
				break;
			}
			if ( ( $comp['code'] === 0 || $comp['code'] >= 500 ) && $attempt < 3 ) {
				sleep( 2 * $attempt );
				continue;
			}
			break;
		}
		if ( ! $verified_ok ) {
			$code = is_array( $comp ) ? (int) ( $comp['code'] ?? 0 ) : 0;
			$err  = ( is_array( $comp ) && isset( $comp['data']['error'] ) ) ? $comp['data']['error'] : ( 'HTTP ' . $code );
			if ( $code === 0 || $code >= 500 ) {
				return $fail_run( 'bk_complete_fail', 'backup verification failed: ' . $err );
			}
			return new WP_Error( 'bk_complete_fail', 'backup verification failed: ' . $err );
		}

		// Persist generational file index ONLY after the Worker confirms verified!
		if ( $scope === 'full' && is_array( $new_file_map ) ) {
			update_option(
				ZS_FLEET_BK_OPT_FILE_INDEX,
				array(
					'generation_id' => $gen_id,
					'chain_depth'   => $new_depth,
					'snapshot_id'   => $snapshot_id,
					'files'         => $new_file_map,
				),
				false
			);
		}
		if ( ! empty( $warnings ) ) {
			error_log( '[zs-fleet] backup ' . $snapshot_id . ' completed with ' . count( $warnings ) . ' warning(s): ' . implode( '; ', array_slice( $warnings, 0, 5 ) ) );
		}

		$local_bytes = (int) $man_enc['bytes'] + array_sum(
			array_map(
				function ( $p ) {
					return (int) ( $p['bytes'] ?? 0 );
				},
				$manifest_parts
			)
		);
		$summary     = array(
			'ok'             => true,
			'run_id'         => $run_id,
			'snapshot_id'    => $snapshot_id,
			'scope'          => $scope,
			'bytes'          => (int) ( $comp['data']['bytes'] ?? $local_bytes ),
			'objects'        => (int) ( $comp['data']['objects_count'] ?? ( count( $manifest_parts ) + 1 ) ),
			'exact_tx'       => (bool) $db_res['exact_tx'],
			'manifest_key'   => $man_up['object_key'],
			'verified_at'    => (string) ( $comp['data']['verified_at'] ?? gmdate( 'c' ) ),
			'warnings_count' => count( $warnings ),
		);
		update_option( ZS_FLEET_BK_OPT_LAST, $summary, false );
		return $summary;
	} catch ( Throwable $e ) {
		return $fail_run( 'bk_exception', $e->getMessage() );
	} finally {
		$cleanup();
	}
}

function zs_fleet_bk_presign_and_upload( $site, $run_id, $part_name, $file_path, $bytes, $sha256 ) {
	$last_err = null;
	for ( $attempt = 1; $attempt <= 3; $attempt++ ) {
		$ps = zs_fleet_bk_api_post(
			'/v1/backup/presign',
			array(
				'site'   => $site,
				'run_id' => $run_id,
				'part'   => $part_name,
				'bytes'  => $bytes,
				'sha256' => $sha256,
			),
			30
		);
		if ( $ps['code'] !== 200 || empty( $ps['data']['url'] ) || empty( $ps['data']['object_key'] ) ) {
			$msg = isset( $ps['data']['error'] ) ? $ps['data']['error'] : ( 'HTTP ' . $ps['code'] );
			if ( ( $ps['code'] === 0 || $ps['code'] >= 500 ) && $attempt < 3 ) {
				sleep( 2 * $attempt );
				continue;
			}
			return new WP_Error( 'bk_presign_fail', "presign {$part_name} failed: {$msg}" );
		}
		$put = zs_fleet_bk_put_presigned( $ps['data']['url'], (array) ( $ps['data']['headers'] ?? array() ), $file_path );
		if ( ! is_wp_error( $put ) ) {
			return array( 'object_key' => (string) $ps['data']['object_key'] );
		}
		$last_err = $put;
		$st       = is_array( $put->get_error_data() ) ? (int) ( $put->get_error_data()['status'] ?? 0 ) : 0;
		if ( ( $st === 0 || $st === 408 || $st === 429 || $st >= 500 ) && $attempt < 3 ) {
			sleep( 2 * $attempt );
			continue;
		}
		return $put;
	}
	return $last_err ?: new WP_Error( 'bk_upload_fail', 'upload failed after retries' );
}

/* ── Scheduled external backups (strictly opt-in via ZS_FLEET_BACKUP_SCHEDULE) ── */

function zs_fleet_bk_schedule() {
	$sched = defined( 'ZS_FLEET_BACKUP_SCHEDULE' ) ? trim( (string) ZS_FLEET_BACKUP_SCHEDULE ) : '';
	if ( ! in_array( $sched, array( 'daily', 'weekly' ), true ) || ! zs_fleet_bk_configured() ) {
		wp_clear_scheduled_hook( ZS_FLEET_BK_HOOK );
		wp_clear_scheduled_hook( ZS_FLEET_BK_RETRY_HOOK );
		return;
	}
	$cur_sched = wp_get_schedule( ZS_FLEET_BK_HOOK );
	if ( $cur_sched !== $sched ) {
		wp_clear_scheduled_hook( ZS_FLEET_BK_HOOK );
		wp_schedule_event( time() + 600, $sched, ZS_FLEET_BK_HOOK );
	}
}

function zs_fleet_bk_cron_run() {
	$sched = defined( 'ZS_FLEET_BACKUP_SCHEDULE' ) ? trim( (string) ZS_FLEET_BACKUP_SCHEDULE ) : '';
	if ( ! in_array( $sched, array( 'daily', 'weekly' ), true ) || ! zs_fleet_bk_configured() ) {
		return;
	}
	// Share the update-engine run lock so scheduled file backups never read plugins mid-apply/rollback.
	$have_ue_lock = false;
	if ( function_exists( 'zs_fleet_ue_lock_acquire' ) ) {
		if ( ! zs_fleet_ue_lock_acquire() ) {
			error_log( '[zs-fleet] scheduled backup deferred: update engine lock busy; retrying in 15m' );
			if ( function_exists( 'wp_schedule_single_event' ) && ( ! function_exists( 'wp_next_scheduled' ) || ! wp_next_scheduled( ZS_FLEET_BK_RETRY_HOOK ) ) ) {
				// Use a dedicated retry hook so wp_get_schedule(ZS_FLEET_BK_HOOK) is never disrupted.
				wp_schedule_single_event( time() + 900, ZS_FLEET_BK_RETRY_HOOK );
			}
			return;
		}
		$have_ue_lock = true;
		// Guarded shutdown net (mirroring zs_fleet_ue_cron_run) so a PHP fatal never strands the lock.
		$lock_released = false;
		$release_lock  = function () use ( &$lock_released ) {
			if ( ! $lock_released ) {
				$lock_released = true;
				if ( function_exists( 'zs_fleet_ue_lock_release' ) ) {
					zs_fleet_ue_lock_release();
				}
			}
		};
		register_shutdown_function( $release_lock );
	}
	try {
		$res = zs_fleet_bk_run( 'full', 'scheduled' );
		if ( is_wp_error( $res ) ) {
			error_log( '[zs-fleet] scheduled backup failed: ' . $res->get_error_message() );
		}
	} finally {
		if ( $have_ue_lock && isset( $release_lock ) ) {
			$release_lock();
		}
	}
}
