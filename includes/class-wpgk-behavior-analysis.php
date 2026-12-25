<?php
/**
 * Davranış analizi, 2. bölüm: toplanan trafik özetini çözümler ve kural önerir.
 *
 * 10 dakikada bir, tamamlanmış dilimler için:
 *  1) Sapma   : her istek sınıfı sitenin 7 günlük normaliyle karşılaştırılır. Öğrenme
 *               bitene kadar sabit eşikler kullanılır. Öğrenilen eşik sabit eşiğin
 *               yarısı ile 10 katı arasında tutulur: trafiği yavaşça artıran bir
 *               saldırgan "normali" istediği yere çekemez.
 *  2) Zincir  : son bir saatte aynı kaynaktan gelen keşif, açık denemesi ve parola
 *               denemesi birlikte değerlendirilir.
 *  3) Öneri   : saldırının ortak özelliklerinden, IP'ye DAYANMAYAN bir kural üretilir
 *               ve son 7 günün kaydında denenir. Normal ziyaretçiye takılıyorsa ya da
 *               karar verecek kadar kayıt yoksa kural önerilmez.
 *  4) Yorum   : istenirse bulgu yapay zekâya açıklatılır. Yalnızca sayılar gönderilir;
 *               yanıt, kuralı ve önem derecesini değiştiremez.
 *
 * Bu sınıf hiçbir şeyi engellemez; kuralı ancak yönetici uygular.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Behavior_Analysis {

	const PENCERE         = 1008; // Saklanan geçmiş: 7 gün (10 dakikalık dilim).
	const OGRENME         = 432;  // Öğrenilmiş eşik ve engel kuralı için gereken geçmiş: 3 gün.
	const ZINCIR          = 6;    // Zincir penceresi: 1 saat.
	const TELAFI          = 6;    // Görev gecikirse geriye dönük çözümlenecek en çok dilim.
	const BIRLESTIR       = 36;   // Aynı kaynağın bulguları 6 saat içinde tek kayıtta toplanır.
	const KURAL_SURE_SN   = 86400;
	const ASGARI_ORNEK    = 100;  // Kural denemesi için gereken en az normal kayıt.
	const ASGARI_KAPSAMA  = 0.6;  // Kural saldırının en az bu kadarını yakalamalı.
	const AZAMI_ZARAR     = 0.001; // Kural normal trafiğin en çok bu kadarına değebilir.
	const HEDEF_ORNEK     = 20;   // Dilim başına hedeflenen normal örnek sayısı.
	const SUPHELI_TOPLAM  = 100000;
	const AZAMI_BULGU     = 50;

	const OZET_SECENEK  = 'wpgk_davranis_ozet';
	const BULGU_SECENEK = 'wpgk_davranis_bulgular';

	const MESGUL = 'Aynı anda başka bir işlem sürüyor; hiçbir şey değiştirilmedi. Lütfen yeniden deneyin.';

	public function __construct() {
		// Analiz kapalıyken de çalışır: eski kayıtların silinmesi kapatmayla durmamalı.
		add_action( 'wpgk_davranis_analiz', array( __CLASS__, 'calistir' ), 10, 0 );
	}

	/**
	 * İstek sınıfları: 10 dakikalık sabit eşik ve açıklama.
	 */
	public static function turler() {
		return array(
			'kesif'      => array( 15, 'Hassas dosya ve eklenti yoklaması' ),
			'saldiri'    => array( 20, 'Açık denemesi' ),
			'giris_hata' => array( 20, 'Başarısız giriş' ),
			'sifirlama'  => array( 15, 'Şifre sıfırlama isteği' ),
			'xmlrpc'     => array( 40, 'XML-RPC isteği' ),
			'rest_red'   => array( 40, 'Reddedilen REST API isteği' ),
			'kayip'      => array( 40, 'Var olmayan farklı adres' ),
			'hata'       => array( 100, 'Sunucu hatası' ),
			'gonderim'   => array( 150, 'Form / AJAX gönderimi' ),
		);
	}

	/* ===================== GÖREV ===================== */

	/**
	 * Zamanlanmış görev: çözümlenmemiş dilimleri işler, eskiyi siler, örnek oranını ayarlar.
	 *
	 * @param int|null $simdi Şimdiki zaman (testler için).
	 */
	public static function calistir( $simdi = null ) {
		$simdiki = WPGK_Behavior_Guard::dilim( $simdi );
		if ( ! WPGK_Behavior_Guard::aktif() ) {
			self::buda( $simdiki );
			return array();
		}
		$durum = get_option( WPGK_Behavior_Guard::DURUM_SECENEK, array() );
		if ( ! is_array( $durum ) || empty( $durum['bas'] ) ) {
			$durum = array( 'bas' => $simdiki, 'son' => $simdiki - 1, 'oran' => 5 );
		}
		// Aynı dilimi iki görev birden çözümlemesin (eşzamanlı wp-cron çağrıları).
		if ( $durum['son'] >= $simdiki - 1 || 1 !== WPGK_Logger::sayac_arttir( 'dav_kilit_' . $simdiki, WPGK_Behavior_Guard::DILIM_SN ) ) {
			update_option( WPGK_Behavior_Guard::DURUM_SECENEK, $durum, true );
			return array();
		}

		$yeni = array();
		for ( $d = max( $durum['son'] + 1, $simdiki - self::TELAFI ); $d < $simdiki; $d++ ) {
			$sonuc = self::dilim_cozumle( $d, (int) $durum['bas'] );
			if ( null === $sonuc ) {
				break; // Bulgu listesi kilitliydi: bu dilim sonraki çalışmada yeniden ele alınır.
			}
			$yeni = array_merge( $yeni, $sonuc );
		}

		$durum['son']  = $d - 1;
		$durum['oran'] = self::ornek_orani( $simdiki );
		update_option( WPGK_Behavior_Guard::DURUM_SECENEK, $durum, true );
		self::buda( $simdiki );

		foreach ( array_unique( $yeni ) as $id ) {
			self::yorumla( $id );
		}
		return $yeni;
	}

	/**
	 * Tek bir dilimi çözümler.
	 *
	 * @return string[]|null Yeni oluşan bulguların kimlikleri; bulgular yazılamadıysa null.
	 */
	protected static function dilim_cozumle( $dilim, $bas ) {
		$sayilar = self::sayilar( $dilim );
		if ( ! $sayilar ) {
			return array(); // Boş dilim: eşik hesabında sıfır sayılır.
		}
		$ozet = get_option( self::OZET_SECENEK, array() );
		$ozet = is_array( $ozet ) ? $ozet : array();
		$adaylar = array();

		foreach ( self::turler() as $tur => $bilgi ) {
			$deger = isset( $sayilar[ $tur ] ) ? $sayilar[ $tur ] : 0;
			// Form/AJAX yoğunluğu siteden siteye çok değişir; öğrenilmeden yorumlanmaz.
			if ( 'gonderim' === $tur && $dilim - $bas < self::OGRENME ) {
				continue;
			}
			$esik = self::esik( $tur, $ozet, $dilim, $bas );
			if ( $deger >= $esik ) {
				$adaylar[] = array(
					'tur'    => $tur,
					'deger'  => $deger,
					'esik'   => $esik,
					'seviye' => 'uyari',
					'filtre' => array( 'turler' => array( $tur ), 'bas' => $dilim, 'son' => $dilim ),
				);
			}
		}
		if ( $sayilar['satir'] >= WPGK_Behavior_Guard::SUPHELI_KOTA ) {
			$adaylar[] = array(
				'tur'    => 'tasma',
				'deger'  => $sayilar['satir'],
				'esik'   => WPGK_Behavior_Guard::SUPHELI_KOTA,
				'seviye' => 'kritik',
				'filtre' => array( 'turler' => array( 'kesif', 'saldiri', 'giris_hata', 'xmlrpc', 'rest_red', 'kayip' ), 'bas' => $dilim, 'son' => $dilim ),
			);
		}
		$adaylar = array_merge( $adaylar, self::zincirler( $dilim ) );

		$ozet[ $dilim ] = $sayilar;
		foreach ( array_keys( $ozet ) as $d ) {
			if ( $d <= $dilim - self::PENCERE ) {
				unset( $ozet[ $d ] );
			}
		}
		update_option( self::OZET_SECENEK, $ozet, false );

		if ( ! $adaylar ) {
			return array();
		}
		return self::kilitli(
			function () use ( $adaylar, $dilim ) {
				return self::bulgulari_yaz( $adaylar, $dilim );
			}
		);
	}

	/**
	 * Dilimdeki sınıf sayıları. "kayip" için istek değil FARKLI yol sayılır: tek bir
	 * bozuk bağlantıya gelen binlerce ziyaretçi tarama değildir. Arama motorlarının
	 * eski adresleri yoklaması da sayılmaz.
	 */
	protected static function sayilar( $dilim ) {
		global $wpdb;
		$tablo = WPGK_Behavior_Guard::tablo();
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Tablo adı sabittir; {$yer} yalnızca %s yer tutucuları içerir.
		$satirlar = $wpdb->get_results( $wpdb->prepare( "SELECT tur, SUM(adet) AS adet, COUNT(*) AS satir FROM {$tablo} WHERE dilim = %d GROUP BY tur", $dilim ) );
		if ( ! $satirlar ) {
			return array();
		}
		$cikti = array( 'satir' => 0 );
		foreach ( $satirlar as $s ) {
			$cikti[ $s->tur ] = (int) $s->adet;
			if ( ! in_array( $s->tur, WPGK_Behavior_Guard::normal_turler(), true ) ) {
				$cikti['satir'] += (int) $s->satir;
			}
		}
		if ( ! empty( $cikti['kayip'] ) ) {
			$botlar = array( '-' );
			foreach ( $wpdb->get_results( $wpdb->prepare( "SELECT ua_ozet, MAX(ua) AS ua FROM {$tablo} WHERE dilim = %d AND tur = 'kayip' GROUP BY ua_ozet", $dilim ) ) as $s ) {
				if ( WPGK_Behavior_Guard::korunan_bot_mu( $s->ua ) ) {
					$botlar[] = $s->ua_ozet;
				}
			}
			$yer            = implode( ',', array_fill( 0, count( $botlar ), '%s' ) );
			$cikti['kayip'] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT kalip) FROM {$tablo} WHERE dilim = %d AND tur = 'kayip' AND ua_ozet NOT IN ({$yer})", array_merge( array( $dilim ), $botlar ) ) );
		}
		// phpcs:enable
		return $cikti;
	}

	/**
	 * Sınıfın eşiği: öğrenme bitmediyse sabit değer, bittiyse sitenin normali.
	 *
	 * Yoğun dilimler hesaptan çıkarılmaz: çıkarılsaydı trafiği hep sabit eşiğin üstünde
	 * olan bir site kendi normalini hiç öğrenemezdi. Zehirlemeyi %95'lik değer ve
	 * aşağıdaki sınırlar önler.
	 */
	public static function esik( $tur, $ozet, $dilim, $bas ) {
		$turler = self::turler();
		$sabit  = max( 1, (int) apply_filters( 'wpgk_davranis_esik', $turler[ $tur ][0], $tur ) );
		$gecmis = min( self::PENCERE, $dilim - $bas );
		if ( $gecmis < self::OGRENME ) {
			return $sabit;
		}
		$degerler = array();
		foreach ( $ozet as $d => $s ) {
			if ( $d >= $dilim || $d < $dilim - $gecmis ) {
				continue;
			}
			$degerler[] = isset( $s[ $tur ] ) ? (int) $s[ $tur ] : 0;
		}
		// Kaydı olmayan dilimlerde istek gelmemiştir: sıfır sayılır.
		$degerler = array_merge( $degerler, array_fill( 0, max( 1, $gecmis - count( $degerler ) ), 0 ) );
		sort( $degerler );
		$n      = count( $degerler );
		$orta   = $degerler[ (int) floor( ( $n - 1 ) / 2 ) ];
		$p95    = $degerler[ (int) floor( ( $n - 1 ) * 0.95 ) ];
		$sapma  = array();
		foreach ( $degerler as $v ) {
			$sapma[] = abs( $v - $orta );
		}
		sort( $sapma );
		$mad      = $sapma[ (int) floor( ( $n - 1 ) / 2 ) ];
		$ogrenilen = max( 2 * $p95, $orta + 6 * 1.4826 * $mad );
		if ( 'gonderim' === $tur ) {
			// Bu sınıf örneklenir: tek kayıt "oran" kadar istek sayılır; birkaç kayıt artış
			// değildir. Kural da üretmediği için üst sınıra gerek yoktur.
			$durum = get_option( WPGK_Behavior_Guard::DURUM_SECENEK, array() );
			return (int) ceil( max( $sabit / 2, $ogrenilen, 5 * ( isset( $durum['oran'] ) ? (int) $durum['oran'] : 5 ) ) );
		}
		return (int) ceil( max( $sabit / 2, min( 10 * $sabit, $ogrenilen ) ) );
	}

	/* ===================== ZİNCİR ===================== */

	/**
	 * Son bir saatte aynı kaynaktan gelen aşamaları birleştirir.
	 *
	 * Kaynak ya tek adrestir ya da normal trafikte ender görülen bir tarayıcı kimliği.
	 * Yaygın bir kimlik (güncel Chrome gibi) kaynak sayılmaz: birbirinden habersiz
	 * ziyaretçilerin hataları tek saldırı gibi görünürdü.
	 */
	protected static function zincirler( $dilim ) {
		global $wpdb;
		$tablo  = WPGK_Behavior_Guard::tablo();
		$bas    = $dilim - self::ZINCIR + 1;
		$cikti  = array();
		$kimlik = array();

		foreach ( array( 'ua_ozet', 'ip' ) as $alan ) {
			// Yoklama ya da açık denemesi yapmış bir ADRESTEN başarılı giriş tek başına yeter.
			$giris = 'ip' === $alan ? ' OR (b > 0 AND (k >= 5 OR s >= 3))' : '';
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Tablo ve sütun adları sabittir.
			$satirlar = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT {$alan} AS kaynak, MAX(ua_ozet) AS ua_ozet, MAX(ua) AS ua, COUNT(DISTINCT ip) AS adres, MAX(dilim) AS son,
						SUM(IF(tur = 'kesif', adet, 0)) AS k, SUM(IF(tur = 'saldiri', adet, 0)) AS s,
						SUM(IF(tur = 'giris_hata', adet, 0)) AS g, SUM(IF(tur = 'giris_basarili', adet, 0)) AS b
					FROM {$tablo} WHERE dilim BETWEEN %d AND %d AND tur IN ('kesif','saldiri','giris_hata','giris_basarili')
					GROUP BY {$alan} HAVING (k >= 5) + (s >= 3) + (g >= 3) >= 2{$giris} ORDER BY b DESC, SUM(adet) DESC LIMIT 10",
					$bas,
					$dilim
				)
			);
			// phpcs:enable
			$sayi = 0;
			foreach ( (array) $satirlar as $z ) {
				$ip_mi = 'ip' === $alan;
				// Zinciri oluşturan son istek bu dilimde değilse önceki çalışmada zaten bildirildi.
				if ( $sayi >= 3 || (int) $z->son !== $dilim || WPGK_Behavior_Guard::ORTAK_IP === $z->kaynak ) {
					continue;
				}
				if ( ! $ip_mi && ( (int) $z->adres < 3 || ! self::ender_kimlik_mi( $z->ua_ozet, $z->ua, $dilim ) ) ) {
					continue;
				}
				// Başarılı giriş yalnızca aynı ADRESTEN gelirse saldırıya bağlanır.
				$basarili = $ip_mi && (int) $z->b > 0;
				if ( $ip_mi && ! $basarili && isset( $kimlik[ $z->ua_ozet ] ) ) {
					continue; // Aynı kampanya kimlik düzeyinde bildirildi.
				}
				$kimlik[ $z->ua_ozet ] = true;
				$asama                 = array( 'kesif' => (int) $z->k, 'saldiri' => (int) $z->s, 'giris_hata' => (int) $z->g );
				$uc_asama              = $asama['kesif'] >= 5 && $asama['saldiri'] >= 3 && $asama['giris_hata'] >= 3;
				$cikti[]               = array(
					'tur'    => $basarili ? 'zincir_giris' : 'zincir',
					'deger'  => array_sum( $asama ),
					'esik'   => 0,
					'seviye' => $basarili || $uc_asama ? 'kritik' : 'uyari',
					'asama'  => $asama,
					'filtre' => array( 'turler' => array( 'kesif', 'saldiri', 'giris_hata' ), 'bas' => $bas, 'son' => $dilim, $alan => $z->kaynak ),
				);
				$sayi++;
			}
		}
		return $cikti;
	}

	/**
	 * Kimlik, normal trafikte ender mi görülüyor? Karar verecek kadar kayıt yoksa
	 * sıradan tarayıcı kimlikleri ender sayılmaz.
	 */
	protected static function ender_kimlik_mi( $ua_ozet, $ua, $dilim ) {
		$n = self::normal_trafik( array( 'ua_ozet' => $ua_ozet ), $dilim, array() );
		if ( $n['satir'] < self::ASGARI_ORNEK ) {
			return ! WPGK_Behavior_Guard::tarayici_mi( $ua );
		}
		return 0 === $n['kimlikli'] && $n['eslesen'] <= $n['toplam'] * 0.01;
	}

	/* ===================== KURAL ÖNERİSİ ===================== */

	/** Koşulu SQL'e çevirir. Yol karşılaştırması, PHP'deki gibi birebirdir. */
	protected static function kosul_sql( $kosul, &$degerler ) {
		$parca = array();
		foreach ( array( 'ua_ozet', 'yontem', 'kalip', 'kapsam' ) as $alan ) {
			if ( isset( $kosul[ $alan ] ) ) {
				$parca[]    = "BINARY {$alan} = %s";
				$degerler[] = $kosul[ $alan ];
			}
		}
		return $parca ? '(' . implode( ' AND ', $parca ) . ')' : '(1 = 0)';
	}

	/** Bulgunun kapsadığı saldırı satırlarını seçen koşul. */
	protected static function filtre_sql( $filtre, &$degerler ) {
		$turler     = array_values( (array) $filtre['turler'] );
		$sql        = 'dilim BETWEEN %d AND %d AND tur IN (' . implode( ',', array_fill( 0, count( $turler ), '%s' ) ) . ')';
		$degerler[] = (int) $filtre['bas'];
		$degerler[] = (int) $filtre['son'];
		$degerler   = array_merge( $degerler, $turler );
		foreach ( array( 'ip', 'ua_ozet' ) as $alan ) {
			if ( isset( $filtre[ $alan ] ) ) {
				$sql       .= " AND {$alan} = %s";
				$degerler[] = $filtre[ $alan ];
			}
		}
		return $sql;
	}

	/**
	 * Koşulun son 7 günün normal trafiğiyle eşleşmesi.
	 *
	 * @param string[] $haric Saldırıda aynı koşula uyan adresler; onların sıradan
	 *                        istekleri "zarar görecek ziyaretçi" sayılmaz. Giriş yapmış
	 *                        kullanıcılar bu istisnaya GİRMEZ.
	 */
	protected static function normal_trafik( $kosul, $dilim, $haric ) {
		global $wpdb;
		$tablo    = WPGK_Behavior_Guard::tablo();
		$degerler = array();
		$uyan     = self::kosul_sql( $kosul, $degerler );
		$disla    = '';
		if ( $haric ) {
			$disla    = ' AND ip NOT IN (' . implode( ',', array_fill( 0, count( $haric ), '%s' ) ) . ')';
			$degerler = array_merge( $degerler, $haric );
		}
		$uyan2      = self::kosul_sql( $kosul, $degerler );
		$turler     = WPGK_Behavior_Guard::normal_turler();
		$degerler[] = $dilim - self::PENCERE;
		$degerler   = array_merge( $degerler, $turler );
		$yer        = implode( ',', array_fill( 0, count( $turler ), '%s' ) );
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders -- Tablo adı ve koşul iskeleti sabittir; bütün değerler yer tutucuyla geçer.
		$s = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT COUNT(*) AS satir, COALESCE(SUM(adet), 0) AS toplam,
					COALESCE(SUM(IF({$uyan}{$disla}, adet, 0)), 0) AS eslesen,
					COALESCE(SUM(IF({$uyan2} AND (uye = 1 OR tur = 'giris_basarili'), 1, 0)), 0) AS kimlikli
				FROM {$tablo} WHERE dilim > %d AND tur IN ({$yer})",
				$degerler
			),
			ARRAY_A
		);
		// phpcs:enable
		return array_map( 'intval', $s ? $s : array( 'satir' => 0, 'toplam' => 0, 'eslesen' => 0, 'kimlikli' => 0 ) );
	}

	/**
	 * Engel kuralı normal ziyaretçiler için güvenli mi?
	 *
	 * @return true|string Güvenliyse true, değilse nedeni.
	 */
	protected static function guvenli_mi( $kosul, $dilim, $haric ) {
		// Jetpack seyrek bağlandığı için kayıtlarda görünmeyebilir. Denetim burada durur:
		// hem öneride hem "Uygula" anında çalışır, Jetpack arada kurulmuş olsa bile.
		$xmlrpc = ( isset( $kosul['kapsam'] ) && 'xmlrpc' === $kosul['kapsam'] ) || ( isset( $kosul['kalip'] ) && '/xmlrpc.php' === substr( $kosul['kalip'], -11 ) );
		if ( $xmlrpc && ! isset( $kosul['ua_ozet'] ) && WPGK_Util::jetpack_etkin_mi() ) {
			return 'Jetpack bağlantısı xmlrpc.php üzerinden çalışıyor; genel bir kural onu da keserdi.';
		}
		$durum = get_option( WPGK_Behavior_Guard::DURUM_SECENEK, array() );
		if ( empty( $durum['bas'] ) || $dilim - (int) $durum['bas'] < self::OGRENME ) {
			return 'Site trafiği henüz öğreniliyor (3 gün gerekir); kural güvenle denenemiyor.';
		}
		$n = self::normal_trafik( $kosul, $dilim, $haric );
		if ( $n['satir'] < self::ASGARI_ORNEK ) {
			return sprintf( 'Karşılaştırmaya yetecek normal trafik kaydı yok (%d / %d).', $n['satir'], self::ASGARI_ORNEK );
		}
		if ( $n['kimlikli'] > 0 || $n['eslesen'] > $n['toplam'] * self::AZAMI_ZARAR ) {
			return 'Olası kurallar son 7 günün normal ziyaretçilerine de takılıyor.';
		}
		return true;
	}

	/**
	 * Saldırının ortak özelliklerinden, en dardan genişe doğru kural adayları.
	 */
	protected static function kural_adaylari( $filtre ) {
		global $wpdb;
		$tablo = WPGK_Behavior_Guard::tablo();
		$ust   = array();
		foreach ( array( 'ua_ozet, ua', 'kalip, yontem, kapsam', 'kapsam' ) as $i => $alanlar ) {
			$degerler = array();
			$kosul    = self::filtre_sql( $filtre, $degerler );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Tablo ve sütun adları sabittir.
			$ust[ $i ] = $wpdb->get_row( $wpdb->prepare( "SELECT {$alanlar}, SUM(adet) AS adet FROM {$tablo} WHERE {$kosul} GROUP BY {$alanlar} ORDER BY adet DESC LIMIT 1", $degerler ) );
		}
		if ( ! $ust[0] || ! $ust[1] || ! $ust[2] ) {
			return array( array(), 'Saldırı kaydı artık tutulmuyor.' );
		}
		list( $kim, $yol, $kap ) = $ust;
		if ( WPGK_Behavior_Guard::korunan_bot_mu( $kim->ua ) ) {
			return array( array(), 'Trafik kendini arama motoru ya da bilinen bir servis olarak tanıtıyor; yanlışlıkla engellememek için kural önerilmedi.' );
		}

		$adaylar = array();
		if ( 'giris' === $kap->kapsam ) {
			// Giriş sayfası 403 ile kapatılmaz, yoksa site sahibi de kilitlenebilirdi.
			if ( WPGK_Swarm_Guard::aktif() ) {
				$adaylar[] = array( 'eylem' => 'dogrula', 'kosul' => array( 'kapsam' => 'giris' ), 'ua' => '' );
			}
			return array( $adaylar, 'Giriş sayfası doğrulaması için Sürü Koruması açık olmalı.' );
		}

		$betik     = '' !== $kim->ua && ! WPGK_Behavior_Guard::tarayici_mi( $kim->ua );
		$yok_adres = array() === array_diff( $filtre['turler'], array( 'kayip', 'kesif' ) );
		$uc        = in_array( $yol->kapsam, array( 'rest', 'xmlrpc', 'kesif' ), true ) || $yok_adres;
		$acik      = ! in_array( $yol->kapsam, array( 'giris', 'ozel' ), true );
		// /urun-#/ hem olmayan hem GERÇEK ürünlerin kalıbıdır; önbellekteki ürün
		// sayfaları denemede görünmediği için böyle bir kalıba genel kural yazılmaz.
		if ( 'diger' === $yol->kapsam && false !== strpbrk( $yol->kalip, '#*' ) ) {
			$uc = false;
		}

		// Sıradan bir tarayıcı kimliğiyle ya da kimliksiz kural, yalnızca içerik sayfası
		// OLMAYAN adreslere yazılır: önbellekteki bir sayfanın gerçek ziyaretçileri
		// kayıtlarda görünmez ve kuralın onlara zararı denemede fark edilmezdi.
		if ( $acik && ( $betik || ( $uc && '' !== $kim->ua ) ) ) {
			$adaylar[] = array( 'eylem' => 'engelle', 'kosul' => array( 'ua_ozet' => $kim->ua_ozet, 'yontem' => $yol->yontem, 'kalip' => $yol->kalip ) );
		}
		if ( '' !== $kim->ua && ( in_array( $kap->kapsam, array( 'kesif', 'xmlrpc' ), true ) || ( $betik && in_array( $kap->kapsam, array( 'rest', 'diger' ), true ) ) ) ) {
			$adaylar[] = array( 'eylem' => 'engelle', 'kosul' => array( 'ua_ozet' => $kim->ua_ozet, 'kapsam' => $kap->kapsam ) );
		}
		// Kimliksiz REST kuralı önerilmez: seyrek gelen bir webhook örneklere girmemiş olabilir.
		if ( $acik && $uc && 'rest' !== $yol->kapsam ) {
			$adaylar[] = array( 'eylem' => 'engelle', 'kosul' => array( 'yontem' => $yol->yontem, 'kalip' => $yol->kalip ) );
		}
		if ( in_array( $kap->kapsam, array( 'kesif', 'xmlrpc' ), true ) ) {
			$adaylar[] = array( 'eylem' => 'engelle', 'kosul' => array( 'kapsam' => $kap->kapsam ) );
		}
		foreach ( $adaylar as $i => $a ) {
			$adaylar[ $i ]['ua'] = isset( $a['kosul']['ua_ozet'] ) ? $kim->ua : '';
		}
		return array( $adaylar, 'Saldırının ortak ve güvenle ayırt edilebilir bir özelliği yok.' );
	}

	/**
	 * Bulgu için ilk güvenli ve yeterli kuralı seçer.
	 *
	 * @return array array( kural|null, neden )
	 */
	protected static function kural_oner( $tur, $filtre, $dilim ) {
		global $wpdb;
		if ( in_array( $tur, array( 'hata', 'gonderim', 'tasma' ), true ) ) {
			return array( null, 'gonderim' === $tur ? 'Form ve ödeme bildirimleri de bu sınıfta olduğu için otomatik kural önerilmez.' : 'Bu bulgu tek bir kuralla karşılanamaz; diğer bulgulara ve sunucu kayıtlarına bakın.' );
		}
		$tablo                  = WPGK_Behavior_Guard::tablo();
		list( $adaylar, $neden ) = self::kural_adaylari( $filtre );
		foreach ( $adaylar as $aday ) {
			$degerler = array();
			$uyan     = self::kosul_sql( $aday['kosul'], $degerler );
			$secim    = self::filtre_sql( $filtre, $degerler );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders -- Koşul iskeleti sabittir; değerler yer tutucuyla geçer.
			$s = $wpdb->get_row( $wpdb->prepare( "SELECT SUM(IF({$uyan}, adet, 0)) AS uyan, SUM(adet) AS toplam, SUM(IF(durum = 4, adet, 0)) AS reddedilen FROM {$tablo} WHERE {$secim}", $degerler ) );
			if ( ! $s || (int) $s->toplam < 1 || $s->uyan / $s->toplam < self::ASGARI_KAPSAMA ) {
				continue;
			}
			if ( 'xmlrpc' === $tur && (int) $s->reddedilen === (int) $s->toplam ) {
				return array( null, 'Bu istekler zaten engelleniyor; ek kurala gerek yok.' );
			}
			$haric = 'engelle' === $aday['eylem'] ? self::saldiran_adresler( $aday['kosul'], $filtre ) : array();
			$sonuc = 'engelle' === $aday['eylem'] ? self::guvenli_mi( $aday['kosul'], $dilim, $haric ) : true;
			if ( true === $sonuc ) {
				$aday['kapsama'] = round( 100 * $s->uyan / $s->toplam );
				return array( $aday, '' );
			}
			$neden = $sonuc;
		}
		return array( null, $neden );
	}

	/** Saldırıda koşula en az üç kez uyan adresler. */
	protected static function saldiran_adresler( $kosul, $filtre ) {
		global $wpdb;
		$tablo      = WPGK_Behavior_Guard::tablo();
		$degerler   = array();
		$secim      = self::filtre_sql( $filtre, $degerler ) . ' AND ' . self::kosul_sql( $kosul, $degerler );
		$degerler[] = WPGK_Behavior_Guard::ORTAK_IP;
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders -- Koşul iskeleti sabittir; değerler yer tutucuyla geçer.
		return $wpdb->get_col( $wpdb->prepare( "SELECT ip FROM {$tablo} WHERE {$secim} AND ip <> %s GROUP BY ip HAVING SUM(adet) >= 3 LIMIT 1000", $degerler ) );
	}

	/* ===================== BULGULAR ===================== */

	/**
	 * Bulgu ve kural listelerini oku-değiştir-yaz işlemlerini sıraya sokar. Görev ile
	 * yöneticiler aynı anda yazarsa biri diğerinin kararını geri alabilirdi.
	 *
	 * @return mixed İşlemin sonucu; kilit alınamadıysa null.
	 */
	protected static function kilitli( $islem ) {
		$no = WPGK_Logger::kilit_al( 'dav_liste', 120 );
		if ( ! $no ) {
			return null;
		}
		try {
			return $islem();
		} finally {
			WPGK_Logger::kilit_birak( 'dav_liste', $no );
		}
	}

	public static function bulgular() {
		// Görev ile panel ayrı süreçlerdir; önbellekteki eski liste yeni kararı ezmesin.
		wp_cache_delete( self::BULGU_SECENEK, 'options' );
		$liste = get_option( self::BULGU_SECENEK, array() );
		return is_array( $liste ) ? $liste : array();
	}

	protected static function bulgulari_yaz( $adaylar, $dilim ) {
		global $wpdb;
		$tablo  = WPGK_Behavior_Guard::tablo();
		$liste  = self::bulgular();
		$aktif  = WPGK_Behavior_Guard::kurallar( true );
		$yeni   = array();
		$kayit  = array();

		foreach ( $adaylar as $a ) {
			$degerler = array();
			$secim    = self::filtre_sql( $a['filtre'], $degerler );
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders -- Koşul iskeleti sabittir; değerler yer tutucuyla geçer.
			$genel = $wpdb->get_row( $wpdb->prepare( "SELECT SUM(adet) AS istek, COUNT(DISTINCT ip) AS ip, COUNT(DISTINCT kalip) AS yol, COUNT(DISTINCT ua_ozet) AS kimlik FROM {$tablo} WHERE {$secim}", $degerler ) );
			$ana   = $wpdb->get_row( $wpdb->prepare( "SELECT ua_ozet, MAX(ua) AS ua, SUM(adet) AS adet FROM {$tablo} WHERE {$secim} GROUP BY ua_ozet ORDER BY adet DESC LIMIT 1", $degerler ) );
			// phpcs:enable
			if ( ! $genel || ! $ana ) {
				continue;
			}
			$baskin  = $ana->adet >= $genel->istek * self::ASGARI_KAPSAMA;
			$anahtar = $a['tur'] . '|' . ( $baskin ? $ana->ua_ozet : '' ) . ( 'zincir_giris' === $a['tur'] ? '|' . $a['filtre']['ip'] : '' );

			// Aynı kaynağın süren saldırısı tek bulguda toplanır.
			$id = '';
			foreach ( $liste as $eski_id => $b ) {
				$susturulmus = 'yoksayildi' === $b['durum'] && $dilim < $b['karar'] + self::PENCERE
					&& ( 'kritik' !== $a['seviye'] || 'kritik' === $b['seviye'] ); // Ağırlaşan saldırı susturulmaz.
				$suruyor     = 'yoksayildi' !== $b['durum'] && $dilim - $b['filtre']['son'] <= self::BIRLESTIR
					&& ( 'yeni' === $b['durum'] || isset( $aktif[ $eski_id ] ) );
				if ( $b['anahtar'] === $anahtar && ( $susturulmus || $suruyor ) ) {
					$id = $eski_id;
					break;
				}
			}
			if ( '' !== $id && 'yoksayildi' === $liste[ $id ]['durum'] ) {
				continue;
			}

			$yukseldi = '' === $id || ( 'kritik' === $a['seviye'] && 'kritik' !== $liste[ $id ]['seviye'] );
			if ( '' === $id ) {
				$id           = substr( md5( $anahtar . '|' . $dilim . '|' . wp_rand() ), 0, 12 );
				$liste[ $id ] = array( 'anahtar' => $anahtar, 'tur' => $a['tur'], 'durum' => 'yeni', 'ilk' => $dilim, 'istek' => 0, 'ip' => 0, 'kural' => null, 'yorum' => '', 'karar' => 0 );
				$yeni[]       = $id;
			} else {
				$a['filtre']['bas'] = max( $liste[ $id ]['filtre']['bas'], $dilim - self::BIRLESTIR );
			}
			$b           = $liste[ $id ];
			$b['seviye'] = isset( $b['seviye'] ) && 'kritik' === $b['seviye'] ? 'kritik' : $a['seviye'];
			$b['filtre'] = $a['filtre'];
			$b['istek']  = max( $b['istek'], (int) $genel->istek );
			$b['ip']     = max( $b['ip'], (int) $genel->ip );
			$b['yol']    = (int) $genel->yol;
			$b['kimlik'] = (int) $genel->kimlik;
			$b['ua']     = $baskin ? $ana->ua : '';
			$b['deger']  = $a['deger'];
			$b['esik']   = $a['esik'];
			$b['asama']  = isset( $a['asama'] ) ? $a['asama'] : array();
			if ( 'yeni' === $b['durum'] ) {
				list( $b['kural'], $b['neden'] ) = self::kural_oner( $b['tur'], $b['filtre'], $dilim );
			}
			$liste[ $id ] = $b;
			if ( $yukseldi ) {
				$kayit[] = $b;
			}
		}

		// En yeni 50 bulgu tutulur.
		uasort(
			$liste,
			function ( $a, $b ) {
				return $b['filtre']['son'] - $a['filtre']['son'];
			}
		);
		update_option( self::BULGU_SECENEK, array_slice( $liste, 0, self::AZAMI_BULGU, true ), false );

		foreach ( $kayit as $b ) {
			WPGK_Logger::kaydet( 'davranis', 'davranis_' . $b['tur'], self::ozet_metni( $b ) . ( $b['kural'] ? ' Panelde onayınızı bekleyen bir kural önerisi var.' : '' ), $b['seviye'] );
		}
		return $yeni;
	}

	public static function baslik( $b ) {
		$turler = self::turler();
		switch ( $b['tur'] ) {
			case 'zincir':
				return 'Çok aşamalı saldırı';
			case 'zincir_giris':
				return 'Saldırgan adresten BAŞARILI giriş';
			case 'tasma':
				return 'Aşırı yoğun şüpheli trafik';
		}
		return isset( $turler[ $b['tur'] ] ) ? $turler[ $b['tur'] ][1] . ' artışı' : $b['tur'];
	}

	/** Bulgunun, saldırganın yazdığı hiçbir metni içermeyen özeti. */
	public static function ozet_metni( $b ) {
		if ( 'zincir' === $b['tur'] || 'zincir_giris' === $b['tur'] ) {
			return sprintf(
				'Aynı kaynak (%d adres) bir saat içinde %d hassas dosya yoklaması, %d açık denemesi ve %d başarısız giriş yaptı.%s',
				$b['ip'],
				$b['asama']['kesif'],
				$b['asama']['saldiri'],
				$b['asama']['giris_hata'],
				'zincir_giris' === $b['tur'] ? ' Aynı adresten başarılı bir giriş de var. Bu siz değilseniz parolaları hemen değiştirin ve oturumları kapatın.' : ''
			);
		}
		if ( 'tasma' === $b['tur'] ) {
			return sprintf( '10 dakikada en az %d farklı şüpheli istek geldi. Kayıt sınırı dolduğu için bu dilimdeki kayıtlar eksik.', $b['deger'] );
		}
		return sprintf( '%s: 10 dakikada %d (sitenin eşiği %d), %d adresten.', self::baslik( $b ), $b['deger'], $b['esik'], $b['ip'] );
	}

	/** Kuralın panelde gösterilecek açıklaması (çağıran taraf kaçırır). */
	public static function kural_metni( $k ) {
		if ( 'dogrula' === $k['eylem'] ) {
			return 'Giriş, kayıt ve şifre sıfırlama formları tarayıcıdan kısa bir hesaplama istesin. Adres engellenmez; yalnızca JavaScript kapalı tarayıcılar giriş yapamaz.';
		}
		$kapsamlar = array(
			'kesif'  => 'hassas dosya ve eklenti yoklamaları',
			'xmlrpc' => 'xmlrpc.php',
			'rest'   => 'REST API',
			'diger'  => 'ana sayfa, giriş ve yönetim dışındaki sayfalar',
		);
		$parca = array();
		if ( isset( $k['kosul']['ua_ozet'] ) ) {
			$parca[] = 'tarayıcı kimliği "' . $k['ua'] . '"';
		}
		if ( isset( $k['kosul']['kalip'] ) ) {
			$parca[] = 'istek ' . $k['kosul']['yontem'] . ' ' . $k['kosul']['kalip'];
		}
		if ( isset( $k['kosul']['kapsam'] ) ) {
			$parca[] = 'hedef: ' . ( isset( $kapsamlar[ $k['kosul']['kapsam'] ] ) ? $kapsamlar[ $k['kosul']['kapsam'] ] : $k['kosul']['kapsam'] );
		}
		return 'Şu koşulların hepsine uyan istekler engellensin: ' . implode( '; ', $parca ) . '.';
	}

	/* ===================== YÖNETİCİ KARARLARI ===================== */

	/**
	 * Önerilen kuralı, güvenliğini O ANKİ kayıtla yeniden sınadıktan sonra uygular.
	 *
	 * @return true|string Başarılıysa true, değilse nedeni.
	 */
	public static function uygula( $id ) {
		$sonuc = self::kilitli(
			function () use ( $id ) {
				return self::uygula_kilitli( $id );
			}
		);
		return null === $sonuc ? self::MESGUL : $sonuc;
	}

	protected static function uygula_kilitli( $id ) {
		$liste = self::bulgular();
		if ( empty( $liste[ $id ]['kural'] ) || 'yeni' !== $liste[ $id ]['durum'] ) {
			return 'Bu öneri artık geçerli değil.';
		}
		$k     = $liste[ $id ]['kural'];
		$dilim = WPGK_Behavior_Guard::dilim();
		if ( 'engelle' === $k['eylem'] ) {
			$sonuc = self::guvenli_mi( $k['kosul'], $dilim, self::saldiran_adresler( $k['kosul'], $liste[ $id ]['filtre'] ) );
			if ( true !== $sonuc ) {
				$liste[ $id ]['kural'] = null;
				$liste[ $id ]['neden'] = $sonuc;
				update_option( self::BULGU_SECENEK, $liste, false );
				return 'Kural uygulanmadı. ' . $sonuc;
			}
		}
		$sure              = max( 600, min( 7 * DAY_IN_SECONDS, (int) apply_filters( 'wpgk_davranis_kural_suresi', self::KURAL_SURE_SN ) ) );
		$kurallar          = WPGK_Behavior_Guard::kurallar( true );
		$kurallar[ $id ]   = array( 'eylem' => $k['eylem'], 'kosul' => $k['kosul'], 'ua' => $k['ua'], 'bas' => time(), 'bitis' => time() + $sure );
		update_option( WPGK_Behavior_Guard::KURAL_SECENEK, $kurallar, true );
		$liste[ $id ]['durum'] = 'uygulandi';
		$liste[ $id ]['karar'] = $dilim;
		update_option( self::BULGU_SECENEK, $liste, false );
		WPGK_Logger::kaydet( 'davranis', 'davranis_kural_uygulandi', self::kural_metni( $k ), 'bilgi' );
		return true;
	}

	/**
	 * Bulguyu kapatır; bulgu silinene kadar (en çok 7 gün) aynı kaynağın aynı davranışı
	 * yeniden bildirilmez.
	 *
	 * @return true|string Başarılıysa true, değilse nedeni.
	 */
	public static function yoksay( $id ) {
		$sonuc = self::kilitli(
			function () use ( $id ) {
				$liste = self::bulgular();
				if ( ! isset( $liste[ $id ] ) || 'yeni' !== $liste[ $id ]['durum'] ) {
					return 'Bu bulgu artık karar beklemiyor.';
				}
				$liste[ $id ]['durum'] = 'yoksayildi';
				$liste[ $id ]['karar'] = WPGK_Behavior_Guard::dilim();
				update_option( self::BULGU_SECENEK, $liste, false );
				return true;
			}
		);
		return null === $sonuc ? self::MESGUL : $sonuc;
	}

	/** @return true|string Başarılıysa true, değilse nedeni. */
	public static function kaldir( $id ) {
		$sonuc = self::kilitli(
			function () use ( $id ) {
				$kurallar = WPGK_Behavior_Guard::kurallar( true );
				if ( isset( $kurallar[ $id ] ) ) {
					$metin = self::kural_metni( $kurallar[ $id ] );
					unset( $kurallar[ $id ] );
					update_option( WPGK_Behavior_Guard::KURAL_SECENEK, $kurallar, true );
					WPGK_Logger::kaydet( 'davranis', 'davranis_kural_kaldirildi', $metin, 'bilgi' );
				}
				return true;
			}
		);
		return null === $sonuc ? self::MESGUL : $sonuc;
	}

	/* ===================== BAKIM ===================== */

	/**
	 * Son bir günün normal trafiğine göre örnek oranı: dilim başına yaklaşık 20 kayıt.
	 */
	protected static function ornek_orani( $simdiki ) {
		$toplam = 0;
		$dilim  = 0;
		foreach ( (array) get_option( self::OZET_SECENEK, array() ) as $d => $s ) {
			if ( $d > $simdiki - 144 && ( isset( $s['normal'] ) || isset( $s['gonderim'] ) ) ) {
				$toplam += ( isset( $s['normal'] ) ? $s['normal'] : 0 ) + ( isset( $s['gonderim'] ) ? $s['gonderim'] : 0 );
				$dilim++;
			}
		}
		return $dilim ? max( 1, min( 500, (int) ceil( $toplam / $dilim / self::HEDEF_ORNEK ) ) ) : 5;
	}

	/**
	 * 7 günden eski satırları siler. Uzun süren bir selde şüpheli satırlar toplam sınırı
	 * aşarsa yalnızca onların eskileri atılır; normal örneklere dokunulmaz.
	 */
	protected static function buda( $simdiki ) {
		global $wpdb;
		$tablo  = WPGK_Behavior_Guard::tablo();
		$normal = "'" . implode( "','", array_map( 'esc_sql', WPGK_Behavior_Guard::normal_turler() ) ) . "'";
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Tablo adı ve sınıf listesi sabittir.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$tablo} WHERE dilim <= %d LIMIT 20000", $simdiki - self::PENCERE ) );
		foreach ( array( 144, 36, 7 ) as $yas ) {
			if ( (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$tablo} WHERE tur NOT IN ({$normal})" ) <= self::SUPHELI_TOPLAM ) {
				break;
			}
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$tablo} WHERE dilim < %d AND tur NOT IN ({$normal}) LIMIT 50000", $simdiki - $yas ) );
		}
		// phpcs:enable

		// Bulgu ve kurallar da tarayıcı kimliği ile adres özeti taşır; aynı süreye tabidir.
		self::kilitli(
			function () use ( $simdiki ) {
				$liste = self::bulgular();
				$kalan = array_filter(
					$liste,
					function ( $b ) use ( $simdiki ) {
						return $b['filtre']['son'] > $simdiki - self::PENCERE;
					}
				);
				if ( count( $kalan ) !== count( $liste ) ) {
					update_option( self::BULGU_SECENEK, $kalan, false );
				}
				$etkin = WPGK_Behavior_Guard::kurallar( true );
				if ( count( $etkin ) !== count( (array) get_option( WPGK_Behavior_Guard::KURAL_SECENEK, array() ) ) ) {
					update_option( WPGK_Behavior_Guard::KURAL_SECENEK, $etkin, true );
				}
			}
		);
	}

	/* ===================== YAPAY ZEKÂ YORUMU ===================== */

	/** Yorum özelliği açık ve WordPress'te metin üretebilen bir sağlayıcı tanımlı mı? */
	public static function yorum_acik_mi() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return ! empty( $ayarlar['davranis_ai'] ) && function_exists( 'wp_ai_client_prompt' );
	}

	/**
	 * İstem yalnızca sayılardan ve bizim sabit sınıf adlarımızdan oluşur. Tarayıcı
	 * kimliği ve yol, saldırganın yazdığı metinlerdir; modele komut taşıyabilecekleri
	 * için gönderilmez.
	 */
	public static function istem( $b ) {
		$kimlik = 'karışık';
		if ( $b['ua'] ) {
			$kimlik = WPGK_Behavior_Guard::korunan_bot_mu( $b['ua'] ) ? 'arama motoru olduğunu söylüyor' : ( WPGK_Behavior_Guard::tarayici_mi( $b['ua'] ) ? 'sıradan tarayıcı' : 'betik ya da bot' );
		}
		return "Bir WordPress sitesinin güvenlik eklentisi aşağıdaki bulguyu üretti. Site sahibine, teknik olmayan sade bir Türkçeyle en çok üç cümlede ne olduğunu ve neye dikkat etmesi gerektiğini anlat. Yalnızca verilen sayılara dayan; emin olmadığın şeyi kesin gibi yazma.\n\n"
			. 'Bulgu: ' . self::ozet_metni( $b ) . "\n"
			. sprintf( "İstek: %d, farklı adres: %d, farklı yol: %d, farklı tarayıcı kimliği: %d, baskın kimlik: %s.\n", $b['istek'], $b['ip'], $b['yol'], $b['kimlik'], $kimlik )
			. ( $b['kural'] ? 'Eklenti onay bekleyen, 24 saatlik bir kural önerdi.' : 'Eklenti kural önermedi.' );
	}

	protected static function yorumla( $id ) {
		$liste = self::bulgular();
		if ( ! self::yorum_acik_mi() || ! isset( $liste[ $id ] ) ) {
			return;
		}
		// Bulguları saldırgan tetikleyebilir; ücretli istem sayısı bu yüzden sınırlıdır.
		if ( WPGK_Logger::sayac_oku( 'dav_ai' ) >= 10 ) {
			return;
		}
		$istem = wp_ai_client_prompt( self::istem( $liste[ $id ] ) );
		if ( ! $istem->is_supported_for_text_generation() ) {
			return;
		}
		WPGK_Logger::sayac_arttir( 'dav_ai', DAY_IN_SECONDS );
		$metin = $istem->generate_text();
		if ( is_wp_error( $metin ) || ! is_string( $metin ) ) {
			return;
		}
		// Yanıt beklenirken yönetici karar vermiş olabilir: liste yeniden okunur.
		self::kilitli(
			function () use ( $id, $metin ) {
				$liste = self::bulgular();
				if ( isset( $liste[ $id ] ) ) {
					$liste[ $id ]['yorum'] = WPGK_Util::kes( sanitize_textarea_field( wp_strip_all_tags( $metin ) ), 0, 600 );
					update_option( self::BULGU_SECENEK, $liste, false );
				}
			}
		);
	}
}
