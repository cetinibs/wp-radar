<?php
/**
 * Plugin Name:       CK Radar Security
 * Plugin URI:        https://github.com/cetinibs/wp-radar
 * Description:        Comprehensive WordPress security: brute-force/login protection, security headers and hardening, core file integrity, exploit/intrusion blocking, AI agent firewall, distributed-attack (swarm) protection, traffic behavior analysis, unauthorized user and root-folder detection, and malicious link / SEO-spam cleanup.
 * Version:           3.1.0
 * Requires at least: 5.0
 * Requires PHP:      7.0
 * Author:            Çetin Kaya
 * Author URI:        https://github.com/cetinibs
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       ck-radar-security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Doğrudan erişim engellendi.
}

define( 'WPGK_VERSION', '3.1.0' );
define( 'WPGK_FILE', __FILE__ );
define( 'WPGK_DIR', plugin_dir_path( __FILE__ ) );
define( 'WPGK_URL', plugin_dir_url( __FILE__ ) );
define( 'WPGK_BASENAME', plugin_basename( __FILE__ ) );

require_once WPGK_DIR . 'includes/class-wpgk-util.php';
require_once WPGK_DIR . 'includes/class-wpgk-logger.php';
require_once WPGK_DIR . 'includes/class-wpgk-virustotal.php';
require_once WPGK_DIR . 'includes/class-wpgk-login-security.php';
require_once WPGK_DIR . 'includes/class-wpgk-rate-limit.php';
require_once WPGK_DIR . 'includes/class-wpgk-vuln-scan.php';
require_once WPGK_DIR . 'includes/class-wpgk-user-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-file-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-content-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-exploit-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-login-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-hardening.php';
require_once WPGK_DIR . 'includes/class-wpgk-virtual-patch.php';
require_once WPGK_DIR . 'includes/class-wpgk-ai-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-agent-firewall.php';
require_once WPGK_DIR . 'includes/class-wpgk-swarm-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-behavior-guard.php';
require_once WPGK_DIR . 'includes/class-wpgk-behavior-analysis.php';
require_once WPGK_DIR . 'includes/class-wpgk-behavior-page.php';
require_once WPGK_DIR . 'includes/class-wpgk-admin.php';
require_once WPGK_DIR . 'includes/class-wpgk-plugin.php';

/**
 * Çekirdek bootstrap.
 */
function wpgk_baslat() {
	return WPGK_Plugin::instance();
}
add_action( 'plugins_loaded', 'wpgk_baslat', 1 );

/**
 * Varsayılan ayarlar.
 */
function wpgk_varsayilan_ayarlar() {
	return array(
		// Çekirdek korumalar
		'kullanici_korumasi'      => 1,
		// Yetkisiz admin hesaplarını otomatik etkisizleştir (subscriber + oturum sonlandır).
		// Kilitlenme riski taşıdığından varsayılan KAPALI (opt-in).
		'sahte_admin_otomatik'    => 0,
		'dosya_korumasi'          => 1,
		// Root dizinindeki web shell imzalı PHP dosyalarını otomatik karantinaya al.
		// İmza tabanlı olduğundan yanlış-pozitif riski düşük → varsayılan AÇIK.
		'root_php_otomatik'       => 1,
		'icerik_korumasi'         => 1,
		// Yayındaki spam/doorway içeriği (yazı/sayfa/ürün) otomatik taslağa al.
		// Kanıt kuralı (spam kelime + link, gizli link veya spam başlık) FP riskini
		// düşük tuttuğundan varsayılan AÇIK.
		'spam_icerik_otomatik'    => 1,
		'exploit_korumasi'        => 1,
		'dosya_duzenleme_kapat'   => 1,
		'xmlrpc_kapat'            => 1,
		'xmlrpc_tam_engel'        => 1,
		'pingback_kapat'          => 1,
		'sitemap_kullanici_gizle' => 1,
		// Kök klasör / yapı
		'kok_klasor_korumasi'     => 1,
		'kok_klasor_otomatik_sil' => 1,
		'kok_izinli'              => '',
		'yapi_korumasi'           => 1,
		'cekirdek_butunluk'       => 1,
		// İçerik / link
		'link_korumasi'           => 1,
		'zararli_domainler'       => '',
		// VirusTotal
		'vt_api_key'              => '',
		'vt_otomatik'            => 0,
		// Giriş / brute-force
		'giris_korumasi'          => 1,
		'giris_max_deneme'        => 5,
		'giris_kilit_dk'          => 15,
		'giris_jenerik_hata'      => 1,
		// IP kaynağı: 1 = proxy/CDN başlıklarına güven (XFF/CF), 0 = yalnızca REMOTE_ADDR.
		// GÜVENLİK: Varsayılan 0 (KAPALI). Açık olsa bile başlıklar ancak isteğin
		// gerçekten bilinen bir Cloudflare kenarından geldiği REMOTE_ADDR ile
		// doğrulanırsa kabul edilir; aksi halde saldırgan X-Forwarded-For uydurup
		// tüm IP tabanlı korumaları atlatabilir veya masum bir IP'yi engelletebilir.
		'proxy_guven'             => 0,
		// Giriş güvenliği (2FA / CAPTCHA / IP listeleri) — varsayılan kapalı (opt-in).
		'giris_2fa'               => 0,
		'giris_captcha'           => 0,
		'ip_kara_liste'           => '',
		'ip_beyaz_liste'          => '',
		// Oran sınırlama — varsayılan kapalı.
		'oran_limit'              => 0,
		'oran_max'                => 120,
		'oran_pencere_sn'         => 60,
		'oran_kilit_dk'           => 10,
		// Davranışsal otomatik IP engelleme (tekrarlayan şüpheli olaylar) — varsayılan kapalı.
		'oto_engel'               => 0,
		'oto_engel_esik'          => 20,
		'oto_engel_pencere_dk'    => 60,
		'oto_engel_sure_dk'       => 60,
		// Bilinen açıklar için sanal yama + anahtarsız günlük sürüm denetimi.
		'sanal_yama'              => 1,
		'surum_denetimi'          => 1,
		// AI ajan güvenlik duvarı. Politika: izle | korumali | salt_okunur.
		'ajan_duvari'             => 1,
		'ajan_politika'           => 'korumali',
		'ajan_yazma_limit'        => 120,
		'ai_istem_koru'           => 1,
		'ai_mcp_koru'             => 1,
		'ai_hassas_koru'          => 1,
		'ai_yorum_enjeksiyon'     => 1,
		// İçerik politikası, güvenlik değil: AI görünürlüğünü etkileyebileceği için kapalı.
		'ai_robots'               => 0,
		'ai_egitim_engelle'       => 0,
		// Dağıtık saldırı (ajan sürüsü / botnet) koruması.
		'suru_koruma'             => 1,
		'suru_blok_esik'          => 25,
		'suru_site_esik'          => 30,
		// Davranış analizi: trafiği sitenin normaliyle karşılaştırır, kural ÖNERİR.
		// Hiçbir kural yönetici onayı olmadan uygulanmaz. AI yorumu ücretli bir
		// sağlayıcı kullanabileceği için kapalıdır.
		'davranis_analizi'        => 1,
		'davranis_ai'             => 0,
		// Zafiyet taraması (WPScan) — varsayılan kapalı.
		'vuln_tarama'             => 0,
		'wpscan_token'            => '',
		// Sertleştirme
		'guvenlik_basliklari'     => 1,
		'hsts'                    => 0,
		'hsts_preload'            => 0,
		'surum_gizle'             => 1,
		'dizin_listeleme_kapat'   => 1,
		'hassas_dosya_koru'       => 1,
		'kotu_bot_engelle'        => 1,
		// Bildirim
		'bildirim_eposta'         => get_option( 'admin_email' ),
		'eposta_bildirimi'        => 1,
		'bildirim_throttle_dk'    => 60,
	);
}

/**
 * Etkinleştirme.
 */
function wpgk_etkinlestir() {
	if ( false === get_option( 'wpgk_ayarlar' ) ) {
		add_option( 'wpgk_ayarlar', wpgk_varsayilan_ayarlar() );
	} else {
		// Yükseltmede yeni anahtarları mevcut ayarlara ekle.
		$mevcut = get_option( 'wpgk_ayarlar', array() );
		update_option( 'wpgk_ayarlar', array_merge( wpgk_varsayilan_ayarlar(), (array) $mevcut ) );
	}

	wpgk_guvenilir_listeyi_kur();
	WPGK_Logger::tablo_olustur();
	WPGK_File_Guard::baseline_olustur();
	WPGK_Hardening::htaccess_yaz();
	update_option( 'wpgk_surum', WPGK_VERSION );
	wpgk_gorevleri_planla();

	set_transient( 'wpgk_kok_ilk_gun', 1, DAY_IN_SECONDS );
	WPGK_File_Guard::kok_klasor_tara();
}
register_activation_hook( __FILE__, 'wpgk_etkinlestir' );

/**
 * Kurulum anındaki yöneticileri (liste yoksa) "güvenilir" olarak kaydeder.
 *
 * Çoklu sitede etkinleştirme kancası yalnızca bir sitede çalışır; diğer siteler
 * bu listeyi sürüm denetiminde kurar. Liste olmasaydı bütün yöneticileri
 * yetkisiz sayılırdı.
 */
function wpgk_guvenilir_listeyi_kur() {
	if ( false === get_option( 'wpgk_guvenilir_adminler' ) ) {
		$adminler = get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) );
		add_option( 'wpgk_guvenilir_adminler', array_map( 'intval', wp_list_pluck( $adminler, 'ID' ) ) );
	}
}

/**
 * Davranış analizinin 10 dakikalık aralığı. Etkinleştirme sırasında plugins_loaded
 * çoktan geçtiği için sınıf kurucusunda değil burada eklenir.
 */
function wpgk_cron_araliklari( $araliklar ) {
	$araliklar['wpgk_on_dakika'] = array(
		'interval' => 10 * MINUTE_IN_SECONDS,
		'display'  => 'CK Radar Security (10 dk)',
	);
	return $araliklar;
}
add_filter( 'cron_schedules', 'wpgk_cron_araliklari' ); // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- Dakikalar süren saldırılar daha uzun aralıkta geç görülür; görev birkaç sorgudur.

/**
 * Zamanlanmış görevleri (yoksa) kurar.
 */
function wpgk_gorevleri_planla() {
	if ( ! wp_next_scheduled( 'wpgk_gunluk_tarama' ) ) {
		wp_schedule_event( time(), 'daily', 'wpgk_gunluk_tarama' );
	}
	if ( ! wp_next_scheduled( 'wpgk_saatlik_tarama' ) ) {
		wp_schedule_event( time(), 'hourly', 'wpgk_saatlik_tarama' );
	}
	if ( ! wp_next_scheduled( 'wpgk_davranis_analiz' ) ) {
		wp_schedule_event( time() + 10 * MINUTE_IN_SECONDS, 'wpgk_on_dakika', 'wpgk_davranis_analiz' );
	}
}

/**
 * Devre dışı bırakma: zamanlanmış görevleri ve .htaccess kurallarını temizler.
 */
function wpgk_devre_disi() {
	foreach ( array( 'wpgk_gunluk_tarama', 'wpgk_saatlik_tarama', 'wpgk_davranis_analiz' ) as $kanca ) {
		$zaman = wp_next_scheduled( $kanca );
		if ( $zaman ) {
			wp_unschedule_event( $zaman, $kanca );
		}
	}
	WPGK_Hardening::htaccess_temizle();
}
register_deactivation_hook( __FILE__, 'wpgk_devre_disi' );
