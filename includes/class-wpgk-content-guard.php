<?php
/**
 * İçerik koruması: yazı, yorum ve seçeneklere enjekte edilen
 * porno / kumar / oyun / SEO spam linklerini engeller ve temizler.
 *
 * Yanlış pozitifleri azaltmak için:
 *  - Anahtar kelimeler Unicode kelime sınırlarıyla eşleştirilir
 *    ("bet" → "Betül" veya "sex" → "Essex" eşleşmez).
 *  - İçerik/yorum otomatik engelleme yalnızca "spam kelime + link" birlikte
 *    bulunduğunda veya gizli link enjeksiyonu varsa tetiklenir; tek başına
 *    anahtar kelime yalnızca loglanır.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Content_Guard {

	/** Derlenmiş anahtar kelime regex'i (istek başına bir kez). */
	protected static $regex = null;

	/**
	 * Yasaklı anahtar kelime ve ifadeler.
	 */
	protected static function yasakli_kaliplar() {
		$varsayilan = array(
			// Kumar / bahis
			'casino', 'kumar', 'bahis', 'bet', 'betting', 'slot', 'rulet', 'poker',
			'iddaa', 'jackpot', 'gambling', 'deneme bonusu', 'bonus veren',
			'guvenilir bahis', 'canli casino', 'bahis siteleri', 'sweet bonanza',
			// Endonezya kumar (judi) spam'i — parasite-SEO enjeksiyonlarında çok yaygın
			// ("slot gacor" doorway sayfaları/ürünleri).
			'gacor', 'maxwin', 'judi', 'togel', 'situs slot', 'slot gacor',
			'rtp slot', 'rtp tinggi', 'gampang jp', 'gampang menang', 'gampang pecah',
			'daftar slot', 'agen slot', 'bandar slot', 'bocoran slot', 'pusat slot',
			'link alternatif', 'deposit pulsa', 'judi online', 'taruhan bola',
			'sabung ayam', 'slot online', 'slot88', 'toto macau', 'bet 100',
			// Yetişkin / porno
			'porno', 'porn', 'sex', 'seks', 'xxx', 'escort', 'hentai',
			'viagra', 'cialis', 'erotik', 'sikis', 'adult',
			// Yasa dışı / korsan oyun & yazılım
			'bedava oyun', 'hile apk', 'mod apk', 'crack indir', 'serial key',
			'free robux', 'free vbucks', 'cheat engine', 'aimbot', 'oyun hilesi',
			// Yaygın spam
			'replica watch', 'rolex replica', 'payday loan',
		);

		/**
		 * Yasaklı kalıpları filtrelemeye izin ver.
		 */
		return apply_filters( 'wpgk_yasakli_kaliplar', $varsayilan );
	}

	public function __construct() {
		// Yazı/sayfa kaydında içerik denetimi.
		add_filter( 'wp_insert_post_data', array( $this, 'yazi_denetle' ), 10, 2 );

		// Yorum spam koruması.
		add_filter( 'preprocess_comment', array( $this, 'yorum_denetle' ), 1, 1 );

		// Seçenek enjeksiyonu (ör. blogname, blogdescription).
		add_filter( 'pre_update_option_blogname', array( $this, 'secenek_denetle' ), 10, 2 );
		add_filter( 'pre_update_option_blogdescription', array( $this, 'secenek_denetle' ), 10, 2 );

		// Site adresi kaçırma koruması: siteurl/home ancak güvenilir admin
		// tarafından değiştirilebilir (saldırganlar ziyaretçiyi zararlı siteye
		// yönlendirmek için bu seçenekleri hedefler).
		add_filter( 'pre_update_option_home', array( $this, 'site_adresi_koru' ), 10, 2 );
		add_filter( 'pre_update_option_siteurl', array( $this, 'site_adresi_koru' ), 10, 2 );

		// Seçenek güncelleme açıklarının klasik ikinci adımı: kaydı aç, varsayılan
		// rolü yönetici yap, kendini yönetici olarak kaydet.
		add_filter( 'pre_update_option_users_can_register', array( $this, 'kayit_ayari_koru' ), 10, 3 );
		add_filter( 'pre_update_option_default_role', array( $this, 'kayit_ayari_koru' ), 10, 3 );

		// Sızıntı sonrası gizli/spam link enjeksiyonu için günlük + saatlik tarama
		// (saatlik: enjekte edilen doorway içerik yayında uzun süre kalmasın).
		add_action( 'wpgk_gunluk_tarama', array( $this, 'gizli_link_tara' ) );
		add_action( 'wpgk_saatlik_tarama', array( $this, 'gizli_link_tara' ) );

		// Render anında zararlı link otomatik engelleme (DB'de zaten enjekte
		// edilmiş linkler ön yüzde gösterilmez).
		add_filter( 'the_content', array( $this, 'render_link_temizle' ), 99 );
		add_filter( 'the_excerpt', array( $this, 'render_link_temizle' ), 99 );
		add_filter( 'comment_text', array( $this, 'render_link_temizle' ), 99 );
		add_filter( 'widget_text', array( $this, 'render_link_temizle' ), 99 );
		add_filter( 'widget_block_content', array( $this, 'render_link_temizle' ), 99 );
		// Navigasyon menüsü de temizlenir: saldırganlar "İletişim" gibi menü
		// öğelerinin adresini zararlı siteye çevirebilir.
		add_filter( 'wp_nav_menu_items', array( $this, 'render_link_temizle' ), 99 );
	}

	/**
	 * siteurl/home değişikliğini yalnızca güvenilir admin (veya WP-CLI) yapabilir.
	 * Aksi durumda eski değer korunur ve kritik olay loglanır.
	 */
	public function site_adresi_koru( $yeni, $eski ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['icerik_korumasi'] ) || $yeni === $eski ) {
			return $yeni;
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return $yeni; // Shell erişimi gerektirir; güvenilir bağlam.
		}
		if ( $this->guvenilir_admin_mi() ) {
			WPGK_Logger::kaydet( 'icerik', 'site_adresi_degisti', sprintf( 'Site adresi güvenilir admin tarafından değiştirildi: %s → %s', $eski, $yeni ), 'uyari' );
			return $yeni;
		}
		WPGK_Logger::kaydet( 'icerik', 'site_adresi_kacirma', sprintf( 'YETKİSİZ site adresi değişikliği engellendi (yönlendirme kaçırma girişimi): %s → %s', $eski, $yeni ), 'kritik' );
		return $eski;
	}

	/**
	 * Üyelik kaydını açmayı ve varsayılan rolü değiştirmeyi güvenilir yöneticiye
	 * (veya WP-CLI'ye) bırakır. Kaydı kapatmak her zaman serbesttir.
	 */
	public function kayit_ayari_koru( $yeni, $eski, $secenek ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kullanici_korumasi'] ) || (string) $yeni === (string) $eski
			|| ( 'users_can_register' === $secenek && empty( $yeni ) )
			|| ( defined( 'WP_CLI' ) && WP_CLI ) || $this->guvenilir_admin_mi() ) {
			return $yeni;
		}
		WPGK_Logger::kaydet( 'kullanici', 'kayit_ayari_kacirma', sprintf( 'Yetkisiz üyelik ayarı değişikliği engellendi: %s → %s', $secenek, is_scalar( $yeni ) ? $yeni : '?' ), 'kritik' );
		return $eski;
	}

	/**
	 * Günlük dilde de geçen kalıplar: "Ford Escort", "kart slotu", "adult patients".
	 * Tek başlarına spam kanıtı değildir.
	 */
	protected static function zayif_kaliplar() {
		return array( 'bet', 'betting', 'slot', 'poker', 'rulet', 'jackpot', 'gambling', 'adult', 'sex', 'seks', 'escort', 'erotik', 'xxx', 'viagra', 'cialis', 'link alternatif', 'serial key' );
	}

	/**
	 * Metindeki spam kanıtının gücü.
	 *
	 * İçeriği yayından kaldırmak, bağlantı silmek ya da yorumu reddetmek için güçlü
	 * kanıt (2) aranır: ya yalnızca spam'de geçen bir kalıp ya da en az üç farklı
	 * zayıf kalıp. Zayıf kanıt (1) yalnızca günlüğe yazılır.
	 *
	 * @return int 0 yok, 1 zayıf, 2 güçlü.
	 */
	public static function spam_gucu( $metin, &$eslesme = '' ) {
		$regex = self::regex();
		if ( false === $regex || ! preg_match_all( $regex, wp_strip_all_tags( (string) $metin ), $m ) ) {
			return 0;
		}
		$bulunan = array_unique( array_map( array( 'WPGK_Util', 'kucuk_harf' ), $m[1] ) );
		$guclu   = array_diff( $bulunan, self::zayif_kaliplar() );
		$eslesme = $guclu ? reset( $guclu ) : implode( ', ', array_slice( $bulunan, 0, 3 ) );
		return ( $guclu || count( $bulunan ) >= 3 ) ? 2 : 1;
	}

	/**
	 * Kullanıcının tanımladığı zararlı domain listesi (alt alana izin verir).
	 */
	protected function zararli_domainler() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		$liste   = array();
		if ( ! empty( $ayarlar['zararli_domainler'] ) ) {
			foreach ( preg_split( '/[\r\n,\s]+/', (string) $ayarlar['zararli_domainler'] ) as $d ) {
				$d = strtolower( trim( $d ) );
				$d = preg_replace( '#^https?://#', '', $d );
				$d = trim( $d, '/' );
				if ( '' !== $d ) {
					$liste[] = $d;
				}
			}
		}
		return apply_filters( 'wpgk_zararli_domainler', $liste );
	}

	/**
	 * Tek bir <a> etiketinin zararlı olup olmadığına karar verir.
	 */
	protected function link_zararli_mi( $tam_etiket, $href, $ic_metin ) {
		// 1) Gizli link stili.
		if ( $this->gizli_link_iceriyor_mu( $tam_etiket ) ) {
			return true;
		}
		// 2) Spam anahtar kelimesi (href veya bağlantı metni).
		if ( 2 === self::spam_gucu( $href . ' ' . $ic_metin ) ) {
			return true;
		}
		// 3) Kara liste domain.
		$host = strtolower( (string) wp_parse_url( $href, PHP_URL_HOST ) );
		if ( '' !== $host ) {
			foreach ( $this->zararli_domainler() as $kotu ) {
				if ( $host === $kotu || substr( $host, -strlen( $kotu ) - 1 ) === '.' . $kotu ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Render anında zararlı <a> bağlantılarını çıkarır (metni korur).
	 */
	public function render_link_temizle( $html ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['link_korumasi'] ) || '' === trim( (string) $html ) ) {
			return $html;
		}
		if ( false === stripos( $html, '<a' ) ) {
			return $html; // Bağlantı yok.
		}

		$temiz = preg_replace_callback(
			'/<a\b([^>]*)>(.*?)<\/a>/is',
			function ( $m ) {
				$nitelik  = $m[1];
				$ic_metin = $m[2];
				$href     = '';
				if ( preg_match( '/href\s*=\s*("|\')(.*?)\1/i', $nitelik, $h ) ) {
					$href = $h[2];
				}
				if ( $this->link_zararli_mi( $m[0], $href, $ic_metin ) ) {
					// Log taşmasını önlemek için saatte bir kez kaydet.
					if ( ! get_transient( 'wpgk_render_link_kilit' ) ) {
						set_transient( 'wpgk_render_link_kilit', 1, HOUR_IN_SECONDS );
						WPGK_Logger::kaydet( 'icerik', 'render_zararli_link', 'Ön yüzde zararlı bağlantı temizlendi: ' . WPGK_Util::kes( $href, 0, 150 ), 'uyari' );
					}
					return $ic_metin; // Bağlantıyı kaldır, görünen metni koru.
				}
				return $m[0];
			},
			$html
		);

		return ( null === $temiz ) ? $html : $temiz;
	}

	/**
	 * Anahtar kelime regex'ini (Unicode sınırlı) derler ve önbelleğe alır.
	 */
	protected static function regex() {
		if ( null !== self::$regex ) {
			return self::$regex;
		}
		$parcalar = array();
		foreach ( self::yasakli_kaliplar() as $kalip ) {
			$kalip = trim( (string) $kalip );
			if ( '' !== $kalip ) {
				$parcalar[] = preg_quote( $kalip, '/' );
			}
		}
		if ( empty( $parcalar ) ) {
			self::$regex = false;
			return false;
		}
		// Her iki yanında harf/rakam OLMAYAN konumda eşleştir (kelime sınırı).
		self::$regex = '/(?<![\p{L}\p{N}])(' . implode( '|', $parcalar ) . ')(?![\p{L}\p{N}])/iu';
		return self::$regex;
	}

	/**
	 * Metin bir bağlantı içeriyor mu? (http(s):// veya <a href)
	 */
	protected function link_iceriyor_mu( $metin ) {
		return (bool) preg_match( '/(https?:\/\/|<a\s[^>]*href\s*=)/i', (string) $metin );
	}

	/**
	 * Gizli/spam link enjeksiyonunu (display:none, position:absolute vb.) yakala.
	 */
	protected function gizli_link_iceriyor_mu( $html ) {
		return (bool) preg_match(
			'/<a[^>]+style\s*=\s*["\'][^"\']*(display\s*:\s*none|visibility\s*:\s*hidden|position\s*:\s*absolute|text-indent\s*:\s*-?\d{3,}|font-size\s*:\s*0)/i',
			(string) $html
		);
	}

	/**
	 * Mevcut kullanıcının güvenilir admin olup olmadığı.
	 */
	protected function guvenilir_admin_mi() {
		return current_user_can( 'manage_options' )
			&& in_array( (int) get_current_user_id(), WPGK_User_Guard::guvenilir_adminler(), true );
	}

	/**
	 * Yazı kaydından önce spam/porno/kumar/oyun link enjeksiyonunu denetle.
	 */
	public function yazi_denetle( $data, $postarr ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['icerik_korumasi'] ) ) {
			return $data;
		}

		// Revizyon ve otomatik kayıtları atla.
		$tur = isset( $data['post_type'] ) ? $data['post_type'] : '';
		if ( 'revision' === $tur || ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) ) {
			return $data;
		}

		$icerik   = isset( $data['post_content'] ) ? $data['post_content'] : '';
		$baslik   = isset( $data['post_title'] ) ? $data['post_title'] : '';
		$birlesik = $baslik . ' ' . $icerik;

		$eslesme = '';
		$spam    = self::spam_gucu( $birlesik, $eslesme );
		$link    = $this->link_iceriyor_mu( $icerik );
		$gizli   = $this->gizli_link_iceriyor_mu( $icerik );

		// Engelleme koşulu: güçlü spam kanıtı + bağlantı birlikte, ya da gizli link.
		$engelle = ( 2 === $spam && $link ) || $gizli;

		if ( ! $spam && ! $gizli ) {
			return $data; // Temiz.
		}

		// Güvenilir admin: asla engelleme, yalnızca bilgilendir.
		if ( $this->guvenilir_admin_mi() ) {
			WPGK_Logger::kaydet( 'icerik', 'admin_icerik_uyari', 'Yöneticinin içeriğinde şüpheli kalıp: ' . ( $gizli ? 'gizli link' : $eslesme ), 'uyari' );
			return $data;
		}

		if ( $engelle ) {
			$data['post_status'] = 'draft';
			WPGK_Logger::kaydet(
				'icerik',
				'spam_enjeksiyon_engellendi',
				sprintf( 'Şüpheli içerik taslağa alındı ("%s"). Kalıp: %s', $baslik, $gizli ? 'gizli link' : $eslesme ),
				'kritik'
			);
		} else {
			// Bağlantı yok ya da kelime tek başına kanıt değil: engelleme, kaydet.
			WPGK_Logger::kaydet( 'icerik', 'icerik_kelime_uyari', 'İçerikte spam olabilecek kelime (engellenmedi): ' . $eslesme, 'bilgi' );
		}

		return $data;
	}

	/**
	 * Yorumlarda spam/porno/kumar link engelleme.
	 */
	public function yorum_denetle( $commentdata ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['icerik_korumasi'] ) ) {
			return $commentdata;
		}

		// Güvenilir admin yorumlarına dokunma.
		if ( $this->guvenilir_admin_mi() ) {
			return $commentdata;
		}

		$icerik = isset( $commentdata['comment_content'] ) ? $commentdata['comment_content'] : '';
		$yazar  = isset( $commentdata['comment_author_url'] ) ? $commentdata['comment_author_url'] : '';

		$eslesme = '';
		$spam    = 2 === self::spam_gucu( $icerik . ' ' . $yazar, $eslesme );
		$link    = $this->link_iceriyor_mu( $icerik ) || ( '' !== trim( (string) $yazar ) );
		$gizli   = $this->gizli_link_iceriyor_mu( $icerik );

		if ( ( $spam && $link ) || $gizli ) {
			WPGK_Logger::kaydet( 'icerik', 'spam_yorum_engellendi', 'Spam yorum engellendi. Kalıp: ' . ( $gizli ? 'gizli link' : $eslesme ), 'uyari' );
			wp_die(
				esc_html__( 'Yorumunuz güvenlik filtresine takıldı.', 'ck-radar-security' ),
				esc_html__( 'Engellendi', 'ck-radar-security' ),
				array( 'response' => 403 )
			);
		}

		return $commentdata;
	}

	/**
	 * Site başlığı/açıklaması gibi seçeneklere spam enjeksiyonunu engelle.
	 */
	public function secenek_denetle( $yeni, $eski ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['icerik_korumasi'] ) ) {
			return $yeni;
		}

		// Güvenilir admin değişikliklerine izin ver.
		if ( $this->guvenilir_admin_mi() ) {
			return $yeni;
		}

		$eslesme = '';
		if ( 2 === self::spam_gucu( $yeni, $eslesme ) ) {
			WPGK_Logger::kaydet( 'icerik', 'secenek_spam_engellendi', 'Seçenek değişikliği reddedildi. Kalıp: ' . $eslesme, 'kritik' );
			return $eski; // Eski değeri koru.
		}
		return $yeni;
	}

	/**
	 * Yayınlanmış içerikte gizli/spam linklerini tara (sızma sonrası tespit).
	 *
	 * TÜM herkese açık içerik tiplerini kapsar (yazı, sayfa, ürün ve diğer özel
	 * tipler): parasite-SEO saldırıları spam'i çoğunlukla WooCommerce ürünü veya
	 * özel içerik tipi olarak enjekte eder. Başlık da denetlenir ("HIBIKIWIN slot
	 * gacor" gibi doorway başlıkları). Ayar açıksa tespit edilen içerik otomatik
	 * olarak yayından kaldırılıp taslağa alınır.
	 */
	public function gizli_link_tara() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['icerik_korumasi'] ) ) {
			return;
		}

		$otomatik = ! empty( $ayarlar['spam_icerik_otomatik'] );

		// attachment hariç tüm herkese açık içerik tipleri (product vb. dahil).
		$tipler = get_post_types( array( 'public' => true ), 'names' );
		unset( $tipler['attachment'] );
		if ( empty( $tipler ) ) {
			$tipler = array( 'post', 'page' );
		}

		$yazilar = get_posts( array(
			'post_type'      => array_values( $tipler ),
			'post_status'    => 'publish',
			'posts_per_page' => 500,
			'orderby'        => 'modified',
			'order'          => 'DESC',
		) );

		foreach ( $yazilar as $yazi ) {
			$birlesik = $yazi->post_title . ' ' . $yazi->post_content;
			$eslesme  = '';
			$spam     = 2 === self::spam_gucu( $birlesik, $eslesme );
			$link     = $this->link_iceriyor_mu( $yazi->post_content );
			$gizli    = $this->gizli_link_iceriyor_mu( $yazi->post_content );
			// Başlıkta spam kalıbı varsa link şartı aranmaz: doorway başlıkları
			// ("... slot gacor ...") tek başına yeterli kanıttır.
			$baslik_spam = '' !== $yazi->post_title && 2 === self::spam_gucu( $yazi->post_title, $eslesme );

			if ( ! ( ( $spam && $link ) || $gizli || $baslik_spam ) ) {
				continue;
			}

			if ( $otomatik ) {
				wp_update_post( array( 'ID' => $yazi->ID, 'post_status' => 'draft' ) );
				WPGK_Logger::kaydet(
					'icerik',
					'yayinda_spam_taslaga_alindi',
					sprintf( 'Yayındaki spam içerik OTOMATİK yayından kaldırıldı (taslak yapıldı): "%s" (ID %d, tip %s). Kalıp: %s', $yazi->post_title, $yazi->ID, $yazi->post_type, $gizli ? 'gizli link' : $eslesme ),
					'kritik'
				);
			} else {
				WPGK_Logger::kaydet(
					'icerik',
					'yayinda_spam_tespit',
					sprintf( 'Yayındaki içerikte spam tespit edildi: "%s" (ID %d, tip %s). Kalıp: %s', $yazi->post_title, $yazi->ID, $yazi->post_type, $gizli ? 'gizli link' : $eslesme ),
					'kritik'
				);
			}
		}
	}
}
