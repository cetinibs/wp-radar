<?php
/**
 * Kullanıcı koruması: yetkisiz kullanıcı oluşturma ve rol yükseltme engelleme.
 *
 * Eklenti/tema açıklarından kaynaklanan tipik saldırı, saldırgan bir
 * "administrator" hesabı oluşturup kalıcılık sağlamaktır. Bu modül,
 * etkinleştirme anında kaydedilen güvenilir yönetici listesi dışında
 * yeni yönetici oluşturulmasını/atanmasını engeller.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_User_Guard {

	public function __construct() {
		// Yeni kullanıcı oluşturma denetimi (form + programatik).
		add_action( 'user_register', array( $this, 'kayit_sonrasi_denetle' ), 1, 1 );

		// Rol yükseltme / yönetici atama denetimi.
		add_action( 'set_user_role', array( $this, 'rol_degisimi_denetle' ), 1, 3 );
		add_filter( 'can_add_user_to_blog', array( $this, 'blog_ekleme_denetle' ), 1, 4 );

		// Rolün saklandığı kaydı doğrudan izle: add_role() ve update_user_meta() ile
		// yapılan yükseltmeler set_user_role kancasını hiç tetiklemez.
		add_filter( 'add_user_metadata', array( $this, 'yetki_kaydini_hatirla' ), PHP_INT_MAX, 3 );
		add_filter( 'update_user_metadata', array( $this, 'yetki_kaydini_hatirla' ), PHP_INT_MAX, 3 );
		add_action( 'added_user_meta', array( $this, 'yetki_kaydi_denetle' ), 1, 4 );
		add_action( 'updated_user_meta', array( $this, 'yetki_kaydi_denetle' ), 1, 4 );

		// Profil güncellemede admin rolüne sızmayı engelle.
		add_action( 'profile_update', array( $this, 'profil_guncelleme_denetle' ), 1, 2 );

		// Günlük: sahte/şüpheli admin tespiti.
		add_action( 'wpgk_gunluk_tarama', array( $this, 'sahte_admin_tara' ) );
	}

	/**
	 * Güvenilir yönetici ID listesi.
	 */
	public static function guvenilir_adminler() {
		$liste = get_option( 'wpgk_guvenilir_adminler', array() );
		return is_array( $liste ) ? array_map( 'intval', $liste ) : array();
	}

	/**
	 * Bir kullanıcının (varsa) rol atamasını okur.
	 */
	protected function roller_administrator_mi( $roller ) {
		if ( empty( $roller ) ) {
			return false;
		}
		$roller = (array) $roller;
		return in_array( 'administrator', $roller, true );
	}

	/**
	 * Yeni kullanıcı kaydında: yönetici rolüyle oluşturulan ve güvenilir
	 * listede olmayan hesapları geri al.
	 */
	public function kayit_sonrasi_denetle( $user_id ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		// Yönetici olmayan normal kayıtlara dokunma (ayarlanan açık kayıt vb.).
		if ( ! $this->roller_administrator_mi( $user->roles ) ) {
			return;
		}

		// Güvenilir listede olan bir admin ise (ör. yeniden senkron) izin ver.
		if ( in_array( (int) $user_id, self::guvenilir_adminler(), true ) ) {
			return;
		}

		// Eylemi gerçekleştiren oturum güvenilir bir admin mi?
		if ( $this->mevcut_kullanici_guvenilir_admin() ) {
			// Meşru bir admin yeni admin ekliyorsa: listeye dahil et, izin ver.
			$this->guvenilir_listeye_ekle( $user_id );
			WPGK_Logger::kaydet( 'kullanici', 'yeni_admin_onayli', 'Güvenilir yönetici tarafından yeni admin eklendi: ' . $user->user_login, 'bilgi' );
			return;
		}

		// Aksi halde: yetkisiz admin oluşturma → hesabı kaldır.
		WPGK_Logger::kaydet(
			'kullanici',
			'yetkisiz_admin_olusturma',
			sprintf( 'Yetkisiz yönetici hesabı engellendi ve silindi: %s (ID %d)', $user->user_login, $user_id ),
			'kritik'
		);

		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $user_id );
	}

	/**
	 * Rol değişiminde administrator atamasını denetle.
	 */
	public function rol_degisimi_denetle( $user_id, $role, $old_roles ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) ) {
			return;
		}

		if ( 'administrator' !== $role ) {
			return;
		}

		// Zaten güvenilir admin ise sorun yok.
		if ( in_array( (int) $user_id, self::guvenilir_adminler(), true ) ) {
			return;
		}

		// Eylemi yapan güvenilir admin ise onayla ve listeye ekle.
		if ( $this->mevcut_kullanici_guvenilir_admin() ) {
			$this->guvenilir_listeye_ekle( $user_id );
			WPGK_Logger::kaydet( 'kullanici', 'rol_yukseltme_onayli', 'Güvenilir admin tarafından admin rolü verildi: ID ' . $user_id, 'bilgi' );
			return;
		}

		// Yetkisiz yükseltme → eski rolüne geri al.
		$user = get_userdata( $user_id );
		if ( $user ) {
			$geri_rol = ! empty( $old_roles ) ? reset( $old_roles ) : 'subscriber';
			// set_user_role içinde döngüye girmemek için doğrudan ata.
			remove_action( 'set_user_role', array( $this, 'rol_degisimi_denetle' ), 1 );
			$user->set_role( $geri_rol );
			add_action( 'set_user_role', array( $this, 'rol_degisimi_denetle' ), 1, 3 );

			WPGK_Logger::kaydet(
				'kullanici',
				'yetkisiz_rol_yukseltme',
				sprintf( 'Yetkisiz yönetici yükseltmesi geri alındı: %s → %s', $user->user_login, $geri_rol ),
				'kritik'
			);
		}
	}

	/** Yazma öncesi yetki kayıtları: kullanıcı ID => dizi. */
	protected static $onceki_yetkiler = array();

	/**
	 * Bu anahtara yazmak yetki kaydını değiştirebilir mi?
	 *
	 * Veritabanı anahtarı harf duyarsız karşılaştırır: "WP_CAPABILITIES" (ya da görünmez
	 * karakter taşıyan bir benzeri) da gerçek satırı günceller. Yalnızca küçük harf ve
	 * rakamdan oluşan farklı bir anahtar ise gerçek satıra denk gelemez.
	 */
	protected static function yetki_anahtari_mi( $anahtar ) {
		return self::yetki_anahtari() === $anahtar || ! preg_match( '/^[a-z0-9_:.-]+$/', (string) $anahtar );
	}

	protected static function yetki_anahtari() {
		global $wpdb;
		return $wpdb->get_blog_prefix() . 'capabilities';
	}

	/**
	 * Yetki kaydındaki yönetici düzeyindeki rol ve yetkiler.
	 *
	 * WordPress rolü dizinin ANAHTARINDAN okur, değerine bakmaz: "administrator => 0"
	 * da yönetici yapar. Rol olmadan doğrudan yazılan "manage_options" da öyle.
	 */
	protected static function yonetici_yetkileri( $kayit ) {
		$bulunan = array();
		foreach ( is_array( $kayit ) ? $kayit : array() as $ad => $deger ) {
			$rol = get_role( $ad );
			if ( 'administrator' === $ad || ( $rol && ( $rol->has_cap( 'manage_options' ) || $rol->has_cap( 'install_plugins' ) ) ) ) {
				$bulunan[] = $ad;
			} elseif ( $deger && in_array( $ad, array( 'manage_options', 'install_plugins', 'activate_plugins', 'edit_plugins', 'install_themes', 'edit_themes', 'edit_files', 'promote_users', 'create_users', 'edit_users', 'delete_users', 'update_core', 'unfiltered_upload' ), true ) ) {
				$bulunan[] = $ad;
			}
		}
		return $bulunan;
	}

	/**
	 * Yetki kaydının yazmadan önceki hâlini saklar.
	 */
	public function yetki_kaydini_hatirla( $kontrol, $user_id, $anahtar ) {
		if ( self::yetki_anahtari_mi( $anahtar ) ) {
			self::$onceki_yetkiler[ (int) $user_id ] = get_user_meta( $user_id, self::yetki_anahtari(), true );
		}
		return $kontrol;
	}

	/**
	 * Yetki kaydına (wp_capabilities) yetkisiz eklenen yönetici yetkisini geri alır.
	 * Kayıt formundan "wp_capabilities[administrator]" gönderilmesi, eklenti
	 * açıklarındaki en yaygın yetki yükseltme yoludur.
	 *
	 * Yalnızca YENİ eklenen yetkiye bakılır: zaten yönetici olan bir hesabın kaydına
	 * başka bir eklentinin rol eklemesi, o hesabı düşürmemelidir.
	 */
	public function yetki_kaydi_denetle( $meta_id, $user_id, $anahtar, $deger ) {
		$user_id = (int) $user_id;
		if ( ! self::yetki_anahtari_mi( $anahtar ) ) {
			return;
		}
		if ( ! isset( self::$onceki_yetkiler[ $user_id ] ) && self::yetki_anahtari() !== $anahtar ) {
			return; // Önceki hâl bilinmiyor ve anahtar farklı: ilgisiz bir kayıt.
		}
		$onceki = isset( self::$onceki_yetkiler[ $user_id ] ) ? self::$onceki_yetkiler[ $user_id ] : array();
		unset( self::$onceki_yetkiler[ $user_id ] );

		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) || in_array( $user_id, self::guvenilir_adminler(), true ) ) {
			return;
		}
		$kayit = get_user_meta( $user_id, self::yetki_anahtari(), true );
		$yeni  = array_diff( self::yonetici_yetkileri( $kayit ), self::yonetici_yetkileri( $onceki ) );
		if ( ! $yeni ) {
			return;
		}
		if ( $this->mevcut_kullanici_guvenilir_admin() ) {
			if ( in_array( 'administrator', $yeni, true ) ) {
				$this->guvenilir_listeye_ekle( $user_id );
			}
			return;
		}
		$temiz = is_array( $onceki ) && $onceki ? $onceki : array_diff_key( $kayit, array_flip( $yeni ) );
		update_user_meta( $user_id, self::yetki_anahtari(), $temiz );
		WPGK_Logger::kaydet( 'kullanici', 'yetkisiz_rol_yukseltme', sprintf( 'Yetkisiz yönetici yetkisi geri alındı: kullanıcı ID %d (%s).', $user_id, implode( ', ', $yeni ) ), 'kritik' );
	}

	/**
	 * Multisite blog ekleme sırasında admin atamasını denetle.
	 *
	 * @param bool|WP_Error $can_add Eklenebilir mi.
	 * @param int           $user_id Kullanıcı ID.
	 * @param string        $role    Atanan rol.
	 * @param int           $blog_id Blog ID.
	 */
	public function blog_ekleme_denetle( $can_add, $user_id, $role, $blog_id ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) ) {
			return $can_add;
		}
		if ( 'administrator' === $role
			&& ! in_array( (int) $user_id, self::guvenilir_adminler(), true )
			&& ! $this->mevcut_kullanici_guvenilir_admin() ) {
			WPGK_Logger::kaydet( 'kullanici', 'yetkisiz_blog_admin', 'Blog admin atama engellendi: ID ' . $user_id, 'kritik' );
			return new WP_Error( 'wpgk_engellendi', 'Yetkisiz yönetici ataması engellendi.' );
		}
		return $can_add;
	}

	/**
	 * Profil güncellemede gizlice admin rolüne geçişi engelle.
	 */
	public function profil_guncelleme_denetle( $user_id, $old_user_data ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( ! $user || ! $this->roller_administrator_mi( $user->roles ) ) {
			return;
		}

		$eski_admin = in_array( 'administrator', (array) $old_user_data->roles, true );
		if ( $eski_admin || in_array( (int) $user_id, self::guvenilir_adminler(), true ) ) {
			return; // Zaten admindi.
		}

		if ( $this->mevcut_kullanici_guvenilir_admin() ) {
			$this->guvenilir_listeye_ekle( $user_id );
			return;
		}

		// Profil güncellemesiyle yeni admin oluşmuş → geri al.
		remove_action( 'profile_update', array( $this, 'profil_guncelleme_denetle' ), 1 );
		$user->set_role( 'subscriber' );
		add_action( 'profile_update', array( $this, 'profil_guncelleme_denetle' ), 1, 2 );

		WPGK_Logger::kaydet( 'kullanici', 'profil_admin_sizma', 'Profil güncellemeyle admin sızması engellendi: ' . $user->user_login, 'kritik' );
	}

	/**
	 * Günlük tarama: güvenilir listede olmayan administrator hesaplarını yakalar.
	 * (Doğrudan SQL ile DB'ye eklenen sahte adminler dahil.)
	 */
	public function sahte_admin_tara() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) ) {
			return;
		}

		$adminler  = get_users( array( 'role' => 'administrator', 'fields' => array( 'ID', 'user_login' ) ) );
		// Yönetici rolü olmadan doğrudan yönetim yetkisi yazılmış hesaplar.
		$gorulen = wp_list_pluck( $adminler, 'ID' );
		foreach ( get_users( array( 'meta_query' => array( array( 'key' => self::yetki_anahtari(), 'value' => '"manage_options"', 'compare' => 'LIKE' ) ), 'fields' => array( 'ID', 'user_login' ) ) ) as $gizli ) { // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- Günlük taramada bir kez çalışır.
			// Yalnızca bildirilir: bu yetkiyi site sahibi de bilerek vermiş olabilir.
			if ( ! in_array( $gizli->ID, $gorulen, false ) && ! in_array( (int) $gizli->ID, self::guvenilir_adminler(), true ) && user_can( (int) $gizli->ID, 'manage_options' ) ) {
				WPGK_Logger::kaydet( 'kullanici', 'tespit_gizli_yetki', sprintf( 'Yönetici rolü olmadan yönetim yetkisi taşıyan hesap: %s (ID %d). Lütfen inceleyin.', $gizli->user_login, $gizli->ID ), 'kritik' );
			}
		}
		$guvenilir = self::guvenilir_adminler();
		$otomatik  = ! empty( $ayarlar['sahte_admin_otomatik'] );

		// Güvenlik kilidi: listede HÂLÂ en az bir güvenilir admin mevcut olmalı ki
		// otomatik düşürme meşru yöneticileri kilitlemesin. Aksi halde yalnızca raporla.
		$mevcut_guvenilir = 0;
		foreach ( $adminler as $a ) {
			if ( in_array( (int) $a->ID, $guvenilir, true ) ) {
				$mevcut_guvenilir++;
			}
		}

		foreach ( $adminler as $admin ) {
			if ( in_array( (int) $admin->ID, $guvenilir, true ) ) {
				continue;
			}

			if ( $otomatik && $mevcut_guvenilir > 0 ) {
				$this->admin_etkisizlestir( (int) $admin->ID );
				WPGK_Logger::kaydet(
					'kullanici',
					'sahte_admin_etkisizlestirildi',
					sprintf( 'Yetkisiz yönetici etkisizleştirildi (subscriber\'a düşürüldü + tüm oturumları sonlandırıldı): %s (ID %d).', $admin->user_login, $admin->ID ),
					'kritik'
				);
			} else {
				WPGK_Logger::kaydet(
					'kullanici',
					'tespit_sahte_admin',
					sprintf( 'Güvenilir listede olmayan yönetici tespit edildi: %s (ID %d). Lütfen inceleyin.', $admin->user_login, $admin->ID ),
					'kritik'
				);
			}
		}
	}

	/**
	 * Bir kullanıcıyı etkisizleştirir: rolünü subscriber'a düşürür ve tüm oturum
	 * jetonlarını yok eder; böylece saldırganın açık oturumu anında geçersiz olur.
	 */
	protected function admin_etkisizlestir( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$user->remove_all_caps(); // set_role() rol dışında yazılmış yetkileri kaldırmaz.
		// 'subscriber' administrator olmadığından set_user_role kancasında döngü oluşmaz.
		$user->set_role( 'subscriber' );
		if ( class_exists( 'WP_Session_Tokens' ) ) {
			$oturumlar = WP_Session_Tokens::get_instance( $user_id );
			if ( $oturumlar ) {
				$oturumlar->destroy_all();
			}
		}
	}

	/**
	 * Eylemi yapan kişinin güvenilir bir admin oturumu mu olduğunu kontrol et.
	 */
	protected function mevcut_kullanici_guvenilir_admin() {
		// WP-CLI bağlamı shell erişimi gerektirir; güvenilir kabul edilir.
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		$cur = get_current_user_id();
		if ( ! $cur ) {
			return false;
		}
		return in_array( (int) $cur, self::guvenilir_adminler(), true )
			&& user_can( $cur, 'manage_options' );
	}

	/**
	 * Güvenilir admin listesine bir kullanıcı ekle.
	 */
	protected function guvenilir_listeye_ekle( $user_id ) {
		$liste = self::guvenilir_adminler();
		if ( ! in_array( (int) $user_id, $liste, true ) ) {
			$liste[] = (int) $user_id;
			update_option( 'wpgk_guvenilir_adminler', $liste );
		}
	}
}
