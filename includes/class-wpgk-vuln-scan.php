<?php
/**
 * Zafiyet (vulnerability) taraması.
 *
 * Kurulu eklenti, tema ve WordPress çekirdeğinin sürümlerini WPScan API'sindeki
 * bilinen güvenlik açıklarıyla karşılaştırır. Kurulu sürümü etkileyen bir açık
 * bulunursa kritik olay olarak loglanır ve e-posta bildirimi tetiklenir.
 *
 * WPScan taraması API anahtarı gerektirir (ücretsiz katman ~25 istek/gün). Sonuçlar
 * 12 saat önbelleğe alınır ve çalışma başına istek sayısı sınırlandırılır.
 *
 * Anahtar gerektirmeyen ikinci bir denetim her gün çalışır: çekirdek sürümü
 * WordPress.org'un "insecure" listesinden, sık istismar edilen birkaç eklenti/tema
 * ise eklentiyle gelen küçük bir tablodan denetlenir. Bu tablo eksiksiz değildir.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Vuln_Scan {

	const API = 'https://wpscan.com/api/v3/';

	public function __construct() {
		add_action( 'wpgk_gunluk_tarama', array( $this, 'tara' ) );
		add_action( 'wpgk_gunluk_tarama', array( $this, 'surum_denetle' ) );
	}

	/**
	 * Bilinen etkilenen sürüm aralıkları: slug => array( ilk, son (dahil), açıklama ).
	 */
	protected static function etkilenen_surumler() {
		return array(
			'litespeed-cache' => array( array( '0', '7.9.3', 'CVE-2026-125730, CVE-2026-130039, CVE-2026-131695' ) ),
			'revslider'       => array(
				array( '6.0.0', '6.7.55', 'CVE-2026-9050' ),
				array( '7.0.0', '7.0.16', 'CVE-2026-6692, CVE-2026-9050, CVE-2026-57678' ),
			),
			'js_composer'     => array( array( '0', '9.1', 'WPBakery saklı XSS' ) ),
			'ai-engine'       => array( array( '0', '3.1.3', 'CVE-2025-11749 (MCP belirteci sızıntısı)' ) ),
			'betheme'         => array( array( '0', '28.5.7', 'CVE-2026-6261, CVE-2026-6262, CVE-2026-65548' ) ),
		);
	}

	/**
	 * Sürüm, verilen bileşenin bilinen bir açığından etkileniyor mu?
	 *
	 * @return string Açık bilgisi; etkilenmiyorsa ''.
	 */
	public static function etkilenen_acik( $slug, $surum ) {
		$tablo = self::etkilenen_surumler();
		$slug  = strtolower( (string) $slug );
		if ( '' === (string) $surum || ! isset( $tablo[ $slug ] ) ) {
			return '';
		}
		foreach ( $tablo[ $slug ] as $aralik ) {
			if ( version_compare( $surum, $aralik[0], '>=' ) && version_compare( $surum, $aralik[1], '<=' ) ) {
				return $aralik[2];
			}
		}
		return '';
	}

	/**
	 * Anahtar gerektirmeyen günlük sürüm denetimi.
	 */
	public function surum_denetle() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['surum_denetimi'] ) ) {
			return;
		}

		global $wp_version;
		$durumlar = get_transient( 'wpgk_cekirdek_durum' );
		if ( ! is_array( $durumlar ) ) {
			// WordPress'in varsayılan User-Agent'ı site adresini taşır; burada gönderilmez.
			$yanit    = wp_remote_get( 'https://api.wordpress.org/core/stable-check/1.0/', array( 'timeout' => 10, 'user-agent' => 'CK-Radar-Security' ) );
			$durumlar = is_wp_error( $yanit ) ? null : json_decode( wp_remote_retrieve_body( $yanit ), true );
			if ( is_array( $durumlar ) ) {
				set_transient( 'wpgk_cekirdek_durum', $durumlar, 12 * HOUR_IN_SECONDS );
			}
		}
		if ( is_array( $durumlar ) && isset( $durumlar[ $wp_version ] ) && 'insecure' === $durumlar[ $wp_version ] ) {
			$this->surum_bildir( 'WordPress', $wp_version, 'WordPress.org bu sürümü güvensiz olarak işaretliyor' );
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $dosya => $veri ) {
			$acik = self::etkilenen_acik( dirname( $dosya ), $veri['Version'] );
			if ( $acik ) {
				$this->surum_bildir( $veri['Name'], $veri['Version'], $acik );
			}
		}
		foreach ( wp_get_themes() as $slug => $tema ) {
			$acik = self::etkilenen_acik( $slug, $tema->get( 'Version' ) );
			if ( $acik ) {
				$this->surum_bildir( $tema->get( 'Name' ), $tema->get( 'Version' ), $acik );
			}
		}
	}

	/**
	 * Aynı bileşen ve sürüm için haftada bir kritik bildirim üretir.
	 */
	protected function surum_bildir( $ad, $surum, $acik ) {
		$anahtar = 'wpgk_surum_u_' . md5( $ad . '|' . $surum );
		if ( get_transient( $anahtar ) ) {
			return;
		}
		set_transient( $anahtar, 1, WEEK_IN_SECONDS );
		WPGK_Logger::kaydet( 'zafiyet', 'guvensiz_surum_' . sanitize_key( $ad ), sprintf( 'Güvenlik açığı bulunan sürüm: %s %s — %s. Hemen güncelleyin.', wp_strip_all_tags( $ad ), $surum, $acik ), 'kritik' );
	}

	public static function aktif() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return ! empty( $ayarlar['vuln_tarama'] ) && ! empty( $ayarlar['wpscan_token'] );
	}

	/**
	 * Kurulu bileşenleri tarar.
	 */
	public function tara() {
		if ( ! self::aktif() ) {
			return;
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$istek_butcesi = 20; // Bu çalışmada en fazla bu kadar API isteği.
		$bulgu         = 0;

		// 1) Eklentiler (slug = klasör adı).
		foreach ( get_plugins() as $dosya => $veri ) {
			if ( $istek_butcesi <= 0 ) {
				break;
			}
			$slug   = dirname( $dosya );
			$slug   = ( '.' === $slug || '' === $slug ) ? basename( $dosya, '.php' ) : $slug;
			$surum  = isset( $veri['Version'] ) ? $veri['Version'] : '';
			if ( '' === $surum ) {
				continue;
			}
			$istek_butcesi--;
			$bulgu += $this->bilesen_denetle( 'plugins/' . rawurlencode( $slug ), $slug, $surum, 'eklenti' );
		}

		// 2) Temalar.
		foreach ( wp_get_themes() as $slug => $tema ) {
			if ( $istek_butcesi <= 0 ) {
				break;
			}
			$surum = $tema->get( 'Version' );
			if ( ! $surum ) {
				continue;
			}
			$istek_butcesi--;
			$bulgu += $this->bilesen_denetle( 'themes/' . rawurlencode( $slug ), $slug, $surum, 'tema' );
		}

		// 3) WordPress çekirdeği.
		if ( $istek_butcesi > 0 ) {
			global $wp_version;
			if ( ! empty( $wp_version ) ) {
				$surum_anahtar = str_replace( '.', '', $wp_version );
				$bulgu += $this->bilesen_denetle( 'wordpresses/' . rawurlencode( $surum_anahtar ), 'WordPress', $wp_version, 'cekirdek', true );
			}
		}

		WPGK_Logger::kaydet( 'zafiyet', 'vuln_tarama_tamam', sprintf( 'Zafiyet taraması tamamlandı; etkilenen bileşen: %d.', $bulgu ), $bulgu > 0 ? 'kritik' : 'bilgi' );
	}

	/**
	 * Tek bir bileşeni WPScan'de sorgular; kurulu sürümü etkileyen açıkları loglar.
	 *
	 * @return int Bulunan (etkileyen) açık sayısı.
	 */
	protected function bilesen_denetle( $yol, $ad, $surum, $tur, $cekirdek = false ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		$token   = $ayarlar['wpscan_token'];

		$cache_anahtar = 'wpgk_vuln_' . md5( $yol );
		$veri = get_transient( $cache_anahtar );
		if ( false === $veri ) {
			$yanit = wp_remote_get(
				self::API . $yol,
				array(
					'headers' => array( 'Authorization' => 'Token token=' . $token ),
					'timeout' => 15,
				)
			);
			if ( is_wp_error( $yanit ) ) {
				return 0;
			}
			$kod = (int) wp_remote_retrieve_response_code( $yanit );
			if ( 404 === $kod ) {
				set_transient( $cache_anahtar, array(), 12 * HOUR_IN_SECONDS );
				return 0; // WPScan'de kayıt yok.
			}
			if ( 200 !== $kod ) {
				return 0; // 401 (token), 429 (kota) vb. → sessizce geç.
			}
			$govde = json_decode( wp_remote_retrieve_body( $yanit ), true );
			$veri  = $this->aciklari_cikar( $govde, $cekirdek ? $ad : $ad );
			set_transient( $cache_anahtar, $veri, 12 * HOUR_IN_SECONDS );
		}

		$bulundu = 0;
		foreach ( (array) $veri as $acik ) {
			$fixed = isset( $acik['fixed_in'] ) ? $acik['fixed_in'] : null;
			$etkilenir = ( null === $fixed || '' === $fixed )
				? true
				: version_compare( $surum, $fixed, '<' );
			if ( $etkilenir ) {
				$bulundu++;
				WPGK_Logger::kaydet(
					'zafiyet',
					'bilinen_acik',
					sprintf(
						'Bilinen güvenlik açığı (%s): %s %s — %s%s',
						$tur,
						$ad,
						$surum,
						isset( $acik['title'] ) ? WPGK_Util::kes( $acik['title'], 0, 140 ) : 'açık',
						$fixed ? ' (düzeltildi: ' . $fixed . ')' : ' (henüz yama yok)'
					),
					'kritik'
				);
			}
		}
		return $bulundu;
	}

	/**
	 * WPScan yanıtından açık listesini normalize eder.
	 */
	protected function aciklari_cikar( $govde, $ad ) {
		if ( ! is_array( $govde ) ) {
			return array();
		}
		// Yanıt biçimi: { "<slug>": { "vulnerabilities": [ ... ] } }
		$ilk = reset( $govde );
		if ( is_array( $ilk ) && isset( $ilk['vulnerabilities'] ) && is_array( $ilk['vulnerabilities'] ) ) {
			$cikti = array();
			foreach ( $ilk['vulnerabilities'] as $v ) {
				$fixed = null;
				if ( isset( $v['fixed_in'] ) ) {
					$fixed = $v['fixed_in'];
				}
				$cikti[] = array(
					'title'    => isset( $v['title'] ) ? $v['title'] : '',
					'fixed_in' => $fixed,
				);
			}
			return $cikti;
		}
		return array();
	}
}
