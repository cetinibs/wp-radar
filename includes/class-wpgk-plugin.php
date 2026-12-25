<?php
/**
 * Çekirdek bootstrap: tüm koruma modüllerini başlatır.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WPGK_Plugin {

	protected static $instance = null;

	public $user_guard;
	public $file_guard;
	public $content_guard;
	public $exploit_guard;
	public $login_guard;
	public $login_security;
	public $rate_limit;
	public $vuln_scan;
	public $hardening;
	public $virtual_patch;
	public $ai_guard;
	public $agent_firewall;
	public $swarm_guard;
	public $behavior_guard;
	public $behavior_analysis;
	public $behavior_page;
	public $admin;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		$this->user_guard    = new WPGK_User_Guard();
		$this->file_guard    = new WPGK_File_Guard();
		$this->content_guard = new WPGK_Content_Guard();
		$this->exploit_guard  = new WPGK_Exploit_Guard();
		$this->login_guard    = new WPGK_Login_Guard();
		$this->login_security = new WPGK_Login_Security();
		$this->rate_limit     = new WPGK_Rate_Limit();
		$this->vuln_scan      = new WPGK_Vuln_Scan();
		$this->hardening      = new WPGK_Hardening();
		$this->virtual_patch  = new WPGK_Virtual_Patch();
		$this->ai_guard       = new WPGK_AI_Guard();
		$this->agent_firewall = new WPGK_Agent_Firewall();
		$this->swarm_guard    = new WPGK_Swarm_Guard();
		$this->behavior_guard = new WPGK_Behavior_Guard();
		$this->behavior_analysis = new WPGK_Behavior_Analysis();

		if ( is_admin() ) {
			$this->admin         = new WPGK_Admin();
			$this->behavior_page = new WPGK_Behavior_Page();
		}

		// Sürüm yükseltmelerinde şema/ayar güncellemesi (aktivasyon kancası
		// güncellemede yeniden çalışmadığı için gereklidir).
		add_action( 'admin_init', array( $this, 'yukseltme_kontrol' ), 1 );
		add_action( 'wpgk_saatlik_tarama', array( $this, 'yukseltme_kontrol' ), 1 );
		add_action( 'wpgk_gunluk_tarama', array( $this, 'yukseltme_kontrol' ), 1 );

		// Günlük bakım: log tablosunu ve süresi geçmiş sayaçları buda.
		add_action( 'wpgk_gunluk_tarama', array( 'WPGK_Logger', 'buda' ) );
		add_action( 'wpgk_gunluk_tarama', array( 'WPGK_Logger', 'sayac_buda' ) );

		load_plugin_textdomain( 'ck-radar-security', false, dirname( WPGK_BASENAME ) . '/languages' );
	}

	/**
	 * Eklenti sürümü değiştiyse şemayı ve yeni ayar anahtarlarını günceller.
	 * (Yeni atomik sayaç tablosu mevcut kurulumlarda böyle oluşturulur.)
	 *
	 * Yetki aranmaz: istekten hiçbir veri okunmaz ve işlem sürüm başına bir kez
	 * çalışır. Dosyalar panel dışından değiştirildiğinde saatlik görev tamamlar.
	 */
	public function yukseltme_kontrol() {
		$kurulu = get_option( 'wpgk_surum', '' );
		if ( WPGK_VERSION === $kurulu ) {
			return;
		}

		WPGK_Logger::tablo_olustur();

		// Yeni varsayılan anahtarları mevcut ayarlara ekle (mevcut değerleri korur).
		if ( function_exists( 'wpgk_varsayilan_ayarlar' ) ) {
			$mevcut = get_option( 'wpgk_ayarlar', array() );
			update_option( 'wpgk_ayarlar', array_merge( wpgk_varsayilan_ayarlar(), (array) $mevcut ) );
		}

		// Yeni tarama kuralları da ilk gün yalnızca bildirir, dosya taşımaz.
		set_transient( 'wpgk_kok_ilk_gun', 1, DAY_IN_SECONDS );
		wpgk_guvenilir_listeyi_kur();
		wpgk_gorevleri_planla();
		WPGK_Hardening::htaccess_yaz();
		update_option( 'wpgk_surum', WPGK_VERSION );
	}

	private function __clone() {}
	public function __wakeup() {}
}
