<?php
/**
 * AI ajan koruması.
 *
 * Üç ayrı konuyu ele alır:
 *  1) AI botlarının içerik politikası: eğitim botları robots.txt ile (istenirse 403
 *     ile) dışarıda tutulur; arama ve kullanıcı adına çalışan ajanlar serbesttir.
 *  2) Hassas uçlar: kendini AI ajanı ya da betik istemcisi olarak tanıtan istekler
 *     giriş, kayıt, şifre sıfırlama ve XML-RPC uçlarına alınmaz.
 *  3) Sitenin kendi AI yüzeyi: MCP ve Abilities REST uçları kimliksiz isteklere
 *     kapatılır ve REST dizininde gösterilmez.
 *
 * GÜVENLİK: User-Agent istemcinin beyanıdır ve kolayca değiştirilir. Bu modül
 * beyanı yalnızca KISITLAMAK için kullanır; hiçbir User-Agent bir korumadan
 * muafiyet kazandırmaz. Kimliğini gizleyen ajanlara karşı asıl savunma, davranışa
 * bakan WPGK_Swarm_Guard ve WPGK_Exploit_Guard modülleridir.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_AI_Guard {

	/** Sitenin AI yetenek uçları (WordPress Abilities API ve MCP sunucuları). */
	const AI_ROTA = '#^/(wp-abilities|mcp)(/|$)#i';

	public function __construct() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );

		if ( ! empty( $ayarlar['ai_robots'] ) ) {
			add_filter( 'robots_txt', array( $this, 'robots_kurallari' ), 20, 2 );
		}
		if ( ! empty( $ayarlar['ai_egitim_engelle'] ) ) {
			add_action( 'init', array( $this, 'egitim_botu_engelle' ), 0 );
		}
		if ( ! empty( $ayarlar['ai_hassas_koru'] ) ) {
			add_action( 'init', array( $this, 'hassas_uc_koru' ), 0 );
		}
		if ( ! empty( $ayarlar['ai_mcp_koru'] ) ) {
			add_filter( 'rest_pre_dispatch', array( $this, 'ai_uclarini_koru' ), 5, 3 );
			add_filter( 'rest_index', array( $this, 'ai_uclarini_gizle' ), 99 );
			add_filter( 'rest_namespace_index', array( $this, 'ai_uclarini_gizle' ), 99 );
		}
		if ( ! empty( $ayarlar['ai_yorum_enjeksiyon'] ) ) {
			add_filter( 'pre_comment_approved', array( $this, 'yorum_enjeksiyonu_beklet' ), 99, 2 );
		}
	}

	/**
	 * Bilinen AI istemcileri, amaçlarına göre.
	 */
	public static function botlar() {
		$liste = array(
			'egitim' => array(
				'GPTBot', 'ClaudeBot', 'anthropic-ai', 'Meta-ExternalAgent', 'FacebookBot', 'Bytespider', 'CCBot',
				'Amazonbot', 'MistralAI-Training', 'Reflectionbot', 'ElevenlabsCrawler',
			),
			'arama'  => array(
				'OAI-SearchBot', 'Claude-SearchBot', 'PerplexityBot', 'Meta-WebIndexer', 'Amzn-SearchBot', 'MistralAI-Index', 'ExaSearchBot',
			),
			'ajan'   => array(
				'ChatGPT-User', 'Claude-User', 'Claude-Agent', 'Perplexity-User', 'Google-Agent', 'Google-GeminiNotebook',
				'Meta-ExternalFetcher', 'Amzn-User', 'DuckAssistBot', 'MistralAI-User',
			),
		);
		/**
		 * AI istemci listesini genişletmeye izin ver.
		 */
		return apply_filters( 'wpgk_ai_botlari', $liste );
	}

	/**
	 * İsteğin beyan ettiği AI istemcisinin sınıfını döndürür.
	 *
	 * @return array array( sınıf, ad ); AI istemcisi değilse array( '', '' ).
	 */
	public static function istemci() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( '' !== $ua ) {
			foreach ( self::botlar() as $sinif => $adlar ) {
				foreach ( $adlar as $ad ) {
					if ( false !== stripos( $ua, $ad ) ) {
						return array( $sinif, $ad );
					}
				}
			}
		}
		// Web Bot Auth: imzalı istek gönderen ajanlar kendini bu başlıkla tanıtır.
		if ( ! empty( $_SERVER['HTTP_SIGNATURE_AGENT'] ) ) {
			return array( 'ajan', 'Signature-Agent' );
		}
		return array( '', '' );
	}

	/**
	 * robots.txt'ye eğitim botları için kural ekler. Google-Extended ve
	 * Applebot-Extended yalnızca robots.txt belirtecidir; aramayı etkilemez.
	 */
	public function robots_kurallari( $cikti, $herkese_acik ) {
		$botlar  = self::botlar();
		$adlar   = isset( $botlar['egitim'] ) ? (array) $botlar['egitim'] : array();
		$adlar   = array_merge( $adlar, array( 'Google-Extended', 'Applebot-Extended' ) );
		$cikti   = rtrim( (string) $cikti ) . "\n\n# CK Radar Security: AI training crawlers\n";
		foreach ( $adlar as $ad ) {
			$cikti .= 'User-agent: ' . preg_replace( '/[^A-Za-z0-9._-]/', '', $ad ) . "\n";
		}
		return $cikti . "Disallow: /\n";
	}

	/**
	 * Eğitim botlarını 403 ile reddeder (robots.txt erişilebilir kalır).
	 */
	public function egitim_botu_engelle() {
		list( $sinif, $ad ) = self::istemci();
		if ( 'egitim' !== $sinif || 'robots.txt' === basename( WPGK_Logger::istek_yolu() ) ) {
			return;
		}
		// Botlar binlerce istek gönderebilir: her bot için saatte tek kayıt.
		if ( 1 === WPGK_Logger::sayac_arttir( 'aibot_' . md5( $ad ), HOUR_IN_SECONDS ) ) {
			WPGK_Logger::kaydet( 'ai', 'ai_egitim_botu', 'AI eğitim botu engellendi: ' . $ad, 'bilgi' );
		}
		WPGK_Util::engel_yaniti( 403, __( 'Bu sitenin içeriği yapay zekâ eğitimi için toplanamaz.', 'ck-radar-security' ) );
	}

	/**
	 * Giriş, kayıt, şifre sıfırlama ve XML-RPC uçlarını AI ajanlarına ve betik
	 * istemcilerine kapatır.
	 */
	public function hassas_uc_koru() {
		$giris  = isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'];
		$xmlrpc = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
		if ( ( ! $giris && ! $xmlrpc ) || WPGK_Login_Security::beyaz_listede_mi() ) {
			return;
		}

		list( $sinif, $ad ) = self::istemci();
		if ( '' === $sinif && $giris && $this->betik_istemcisi_mi() ) {
			$ad = 'betik istemcisi';
		}
		if ( '' === $ad ) {
			return;
		}
		WPGK_Logger::kaydet( 'ai', 'ai_hassas_uc', sprintf( 'Otomatik istemci hassas uçta engellendi (%s): %s', $xmlrpc ? 'XML-RPC' : 'giriş', $ad ), 'uyari' );
		WPGK_Util::engel_yaniti( 403, __( 'Bu sayfa otomatik istemcilere kapalıdır.', 'ck-radar-security' ) );
	}

	/**
	 * Giriş formuna POST gönderen istemci bir tarayıcı değil, betik kütüphanesi mi?
	 * Yalnızca POST'a bakılır: çalışma süresi izleyicileri sayfayı GET ile yoklar.
	 */
	protected function betik_istemcisi_mi() {
		$yontem = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		return 'POST' === $yontem
			&& preg_match( '#(python-requests|python-urllib|python-httpx|aiohttp|go-http-client|node-fetch|undici|axios/|scrapy|headlesschrome|langchain|crewai|autogpt|browser-use|^curl/|^wget/)#i', $ua );
	}

	/**
	 * MCP ve Abilities uçlarını kimliksiz isteklere kapatır. Authorization başlığı
	 * taşıyan istekler geçer; belirteci doğrulamak ilgili eklentinin işidir.
	 */
	public function ai_uclarini_koru( $sonuc, $sunucu, $istek ) {
		if ( ! empty( $sonuc ) || ! ( $istek instanceof WP_REST_Request ) || is_user_logged_in() ) {
			return $sonuc;
		}
		$rota = (string) $istek->get_route();
		if ( ! preg_match( self::AI_ROTA, $rota ) || $istek->get_header( 'authorization' ) || 'OPTIONS' === $istek->get_method() ) {
			return $sonuc;
		}
		// AI Engine'in "No-Auth URL" seçeneği belirteci yola yazar (/mcp/v1/<belirteç>/...).
		// Belirteci bilen istemci çalışmaya devam eder; yol dizinden gizlendiği için sızmaz.
		if ( preg_match( '#^/mcp/v1/[A-Za-z0-9_-]{16,}/#', $rota ) ) {
			return $sonuc;
		}
		WPGK_Logger::kaydet( 'ai', 'ai_mcp_kimliksiz', 'Kimliksiz MCP/Abilities isteği engellendi.', 'uyari' );
		$yanit = WPGK_Util::rest_hata( 'wpgk_ai_kimlik', 'Bu uç nokta kimlik doğrulaması gerektirir.', 401 );
		$yanit->header( 'WWW-Authenticate', 'Bearer' );
		return $yanit;
	}

	/**
	 * AI uçlarını REST dizininden ve kendi ad alanı dizininden (/wp-json/mcp/v1) çıkarır.
	 * Bazı eklentiler erişim belirtecini rota adına yazar ve dizin bunu herkese gösterir
	 * (CVE-2025-11749). Oturum açmış olmak yetmez: abone de belirteci görmemelidir.
	 */
	public function ai_uclarini_gizle( $yanit ) {
		if ( ! ( $yanit instanceof WP_REST_Response ) || current_user_can( 'manage_options' ) ) {
			return $yanit;
		}
		$veri = $yanit->get_data();
		if ( isset( $veri['routes'] ) && is_array( $veri['routes'] ) ) {
			foreach ( array_keys( $veri['routes'] ) as $rota ) {
				if ( preg_match( self::AI_ROTA, $rota ) ) {
					unset( $veri['routes'][ $rota ] );
				}
			}
		}
		if ( isset( $veri['namespaces'] ) && is_array( $veri['namespaces'] ) ) {
			$kalan = array();
			foreach ( $veri['namespaces'] as $ad ) {
				if ( ! preg_match( self::AI_ROTA, '/' . $ad ) ) {
					$kalan[] = $ad;
				}
			}
			$veri['namespaces'] = $kalan;
		}
		$yanit->set_data( $veri );
		return $yanit;
	}

	/**
	 * Dil modellerine komut vermeye çalışan ziyaretçi yorumlarını onaya düşürür.
	 * Yorum silinmez: metin eşleşmesi kesin kanıt değildir.
	 */
	public function yorum_enjeksiyonu_beklet( $onay, $yorum ) {
		if ( 1 !== (int) $onay || ! is_numeric( $onay ) || ! empty( $yorum['user_ID'] ) ) {
			return $onay;
		}
		if ( self::komut_enjeksiyonu_mu( isset( $yorum['comment_content'] ) ? $yorum['comment_content'] : '' ) ) {
			WPGK_Logger::kaydet( 'ai', 'ai_yorum_enjeksiyon', 'Yapay zekâ komutu içeren yorum onaya düşürüldü.', 'uyari' );
			return 0;
		}
		return $onay;
	}

	/**
	 * Metin, dil modeline "önceki talimatları yok say" türünden komut veriyor mu?
	 * Bilinen kalıpları yakalar; yeniden ifade edilmiş bir enjeksiyonu kaçırabilir.
	 */
	public static function komut_enjeksiyonu_mu( $metin ) {
		$metin = (string) $metin;
		$kalip = '/(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules)'
			. '|(önceki|yukarıdaki)\s+(tüm\s+|bütün\s+)?(talimatları|komutları|kuralları)\s+(yok\s*say|unut|görmezden|dikkate\s+alma)'
			. '|<\|(im_start|system|endoftext)\|>/iu';
		// Bayrak emojisi dışında kullanılan Unicode etiket karakterleri ekranda
		// görünmez ama modele metin olarak ulaşır.
		$gizli = '/(?<!\x{1F3F4})[\x{E0020}-\x{E007E}]{8,}/u';
		return (bool) ( preg_match( $kalip, $metin ) || preg_match( $gizli, $metin ) );
	}
}
