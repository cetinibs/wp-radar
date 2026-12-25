<?php
/**
 * Davranış analizi, 3. bölüm: bulguların ve kural önerilerinin yönetim sayfası.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Behavior_Page {

	public function __construct() {
		add_action( 'admin_init', array( $this, 'karari_isle' ) );
	}

	/**
	 * Uygula / Yoksay / Kaldır düğmeleri. Formdan yalnızca kimlik okunur; kuralın
	 * kendisi sunucudaki kayıttan alınır.
	 */
	public function karari_isle() {
		if ( ! isset( $_POST['wpgk_davranis_nonce'], $_POST['wpgk_karar'], $_POST['wpgk_bulgu'] ) || ! is_string( $_POST['wpgk_bulgu'] ) || ! is_string( $_POST['wpgk_karar'] ) ) {
			return;
		}
		if ( ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['wpgk_davranis_nonce'] ) ), 'wpgk_davranis' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$id    = preg_replace( '/[^a-f0-9]/', '', sanitize_text_field( wp_unslash( $_POST['wpgk_bulgu'] ) ) );
		$sonuc = '';
		switch ( sanitize_key( wp_unslash( $_POST['wpgk_karar'] ) ) ) {
			case 'uygula':
				$cevap = WPGK_Behavior_Analysis::uygula( $id );
				$sonuc = true === $cevap ? 'Kural uygulandı. 24 saat sonra kendiliğinden kalkacak.' : $cevap;
				break;
			case 'yoksay':
				$cevap = WPGK_Behavior_Analysis::yoksay( $id );
				$sonuc = true !== $cevap ? $cevap : 'Bulgu yoksayıldı. Aynı kaynağın aynı davranışı en çok 7 gün bildirilmeyecek; kaynak tek bir tarayıcı kimliği değilse bu, aynı türdeki bütün artışlar için geçerlidir. Saldırı kritik düzeye çıkarsa yine bildirilir.';
				break;
			case 'kaldir':
				$cevap = WPGK_Behavior_Analysis::kaldir( $id );
				$sonuc = true === $cevap ? 'Kural kaldırıldı.' : $cevap;
				break;
		}
		set_transient( 'wpgk_davranis_sonuc_' . get_current_user_id(), $sonuc, 60 );
		wp_safe_redirect( admin_url( 'admin.php?page=wpgk-davranis' ) );
		exit;
	}

	/** Site saatiyle gösterim (wp_date() WordPress 5.3 ister; eklenti 5.0'ı destekler). */
	protected static function tarih( $zaman ) {
		return get_date_from_gmt( gmdate( 'Y-m-d H:i:s', $zaman ), 'd.m.Y H:i' );
	}

	protected static function zaman( $dilim ) {
		return self::tarih( $dilim * WPGK_Behavior_Guard::DILIM_SN );
	}

	protected static function dugme( $id, $karar, $yazi, $sinif = 'secondary' ) {
		?>
		<form method="post" style="display:inline-block;margin:0 6px 0 0;">
			<?php wp_nonce_field( 'wpgk_davranis', 'wpgk_davranis_nonce', false ); ?>
			<input type="hidden" name="wpgk_bulgu" value="<?php echo esc_attr( $id ); ?>" />
			<button type="submit" name="wpgk_karar" value="<?php echo esc_attr( $karar ); ?>" class="button button-<?php echo esc_attr( $sinif ); ?>"><?php echo esc_html( $yazi ); ?></button>
		</form>
		<?php
	}

	public static function render() {
		$durum    = get_option( WPGK_Behavior_Guard::DURUM_SECENEK, array() );
		$ozet     = (array) get_option( WPGK_Behavior_Analysis::OZET_SECENEK, array() );
		$bulgular = WPGK_Behavior_Analysis::bulgular();
		$kurallar = WPGK_Behavior_Guard::kurallar();
		$simdi    = WPGK_Behavior_Guard::dilim();
		$bas      = empty( $durum['bas'] ) ? $simdi : (int) $durum['bas'];
		$gun      = min( 7, ( $simdi - $bas ) / 144 );
		$anahtar  = 'wpgk_davranis_sonuc_' . get_current_user_id();
		$sonuc    = get_transient( $anahtar );
		$turler   = WPGK_Behavior_Analysis::turler();

		$yeni = $gecmis = array();
		foreach ( $bulgular as $id => $b ) {
			if ( 'yeni' === $b['durum'] ) {
				$yeni[ $id ] = $b;
			} else {
				$gecmis[ $id ] = $b;
			}
		}
		?>
		<div class="wrap wpgk-wrap">
			<h1>Davranış Analizi</h1>
			<p class="description">Trafiği 10 dakikada bir sitenin kendi normaliyle karşılaştırır. Bir kural ancak siz <strong>Uygula</strong> derseniz çalışır ve 24 saat sonra kalkar.</p>
			<?php if ( $sonuc ) : ?>
				<?php delete_transient( $anahtar ); ?>
				<div class="notice notice-info inline"><p><?php echo esc_html( $sonuc ); ?></p></div>
			<?php endif; ?>
			<?php if ( ! WPGK_Behavior_Guard::aktif() ) : ?>
				<div class="notice notice-warning inline"><p>Davranış analizi kapalı. <a href="<?php echo esc_url( admin_url( 'admin.php?page=wpgk-panel' ) ); ?>">Ayarlardan</a> açabilirsiniz.</p></div>
			<?php elseif ( $simdi - $bas < WPGK_Behavior_Analysis::OGRENME ) : ?>
				<div class="notice notice-info inline"><p>Site trafiği öğreniliyor: <?php echo esc_html( number_format_i18n( $gun, 1 ) ); ?> / 3 gün. Bu sürede sabit eşikler kullanılır ve engel kuralı önerilmez.</p></div>
			<?php elseif ( isset( $durum['son'] ) && $simdi - $durum['son'] > 12 ) : ?>
				<div class="notice notice-warning inline"><p>Son çözümleme <?php echo esc_html( self::zaman( $durum['son'] ) ); ?> tarihinde yapıldı. WordPress zamanlanmış görevleri (WP-Cron) çalışmıyor olabilir.</p></div>
			<?php endif; ?>

			<div class="wpgk-section">
				<h2>Karar bekleyen bulgular (<?php echo (int) count( $yeni ); ?>)</h2>
				<?php if ( ! $yeni ) : ?>
					<p>Karar bekleyen bulgu yok.</p>
				<?php endif; ?>
				<?php foreach ( $yeni as $id => $b ) : ?>
					<div class="wpgk-card <?php echo 'kritik' === $b['seviye'] ? 'bad' : 'warn'; ?>" style="margin:12px 0;">
						<p style="margin-top:0;"><strong><?php echo esc_html( WPGK_Behavior_Analysis::baslik( $b ) ); ?></strong> · <?php echo esc_html( self::zaman( $b['ilk'] ) ); ?><?php echo $b['ilk'] !== $b['filtre']['son'] ? ' – ' . esc_html( self::zaman( $b['filtre']['son'] + 1 ) ) : ''; ?></p>
						<p><?php echo esc_html( WPGK_Behavior_Analysis::ozet_metni( $b ) ); ?></p>
						<?php if ( $b['ua'] ) : ?>
							<p>En sık görülen tarayıcı kimliği: <code><?php echo esc_html( $b['ua'] ); ?></code></p>
						<?php endif; ?>
						<?php if ( '' !== $b['yorum'] ) : ?>
							<p><strong>Yapay zekâ yorumu (yanılabilir):</strong> <?php echo esc_html( $b['yorum'] ); ?></p>
						<?php endif; ?>
						<?php if ( $b['kural'] ) : ?>
							<p><strong>Önerilen kural:</strong> <?php echo esc_html( WPGK_Behavior_Analysis::kural_metni( $b['kural'] ) ); ?>
							<?php echo esc_html( sprintf( 'Bu bulgudaki isteklerin %%%d kadarını kapsıyor.', $b['kural']['kapsama'] ) ); ?>
							<?php echo 'engelle' === $b['kural']['eylem'] ? 'Son 7 günün kaydında normal ziyaretçilere takılmadı; önbellekten sunulan sayfalar bu kayıtta yer almaz.' : ''; ?></p>
							<?php self::dugme( $id, 'uygula', 'Uygula (24 saat)', 'primary' ); ?>
						<?php else : ?>
							<p><strong>Kural önerilmedi:</strong> <?php echo esc_html( $b['neden'] ); ?></p>
						<?php endif; ?>
						<?php self::dugme( $id, 'yoksay', 'Yoksay' ); ?>
					</div>
				<?php endforeach; ?>
			</div>

			<div class="wpgk-section">
				<h2>Etkin kurallar (<?php echo (int) count( $kurallar ); ?>)</h2>
				<?php if ( ! $kurallar ) : ?>
					<p>Etkin kural yok.</p>
				<?php else : ?>
					<table class="widefat striped">
						<thead><tr><th>Kural</th><th>Engellenen istek</th><th>Bitiş</th><th></th></tr></thead>
						<tbody>
						<?php foreach ( $kurallar as $id => $k ) : ?>
							<tr>
								<td><?php echo esc_html( WPGK_Behavior_Analysis::kural_metni( $k ) ); ?></td>
								<td><?php echo 'engelle' === $k['eylem'] ? (int) WPGK_Logger::sayac_oku( 'dkural_' . $id ) : '—'; ?></td>
								<td><?php echo esc_html( self::tarih( $k['bitis'] ) ); ?></td>
								<td><?php self::dugme( $id, 'kaldir', 'Kaldır' ); ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>
			</div>

			<div class="wpgk-section">
				<h2>Son 24 saat</h2>
				<table class="widefat striped">
					<thead><tr><th>İstek türü</th><th>Toplam</th><th>En yoğun 10 dakika</th><th>Şu anki eşik (10 dk)</th></tr></thead>
					<tbody>
					<?php foreach ( $turler as $tur => $bilgi ) : ?>
						<?php
						$toplam = 0;
						$tepe   = 0;
						foreach ( $ozet as $d => $s ) {
							if ( $d > $simdi - 144 && isset( $s[ $tur ] ) ) {
								$toplam += $s[ $tur ];
								$tepe    = max( $tepe, $s[ $tur ] );
							}
						}
						?>
						<tr>
							<td><?php echo esc_html( $bilgi[1] ); ?></td>
							<td><?php echo (int) $toplam; ?></td>
							<td><?php echo (int) $tepe; ?></td>
							<td><?php echo (int) WPGK_Behavior_Analysis::esik( $tur, $ozet, $simdi, $bas ); ?></td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
				<p class="description">IP adresleri açık yazılmaz; kayıtlar 7 gün sonra silinir. Normal sayfa görüntülemelerinden yaklaşık <?php echo isset( $durum['oran'] ) ? (int) $durum['oran'] : 5; ?> istekten biri örnek olarak tutulur. Önbellekten sunulan sayfalar, düzenleme yetkili kullanıcılar ve beyaz listedeki adresler kaydedilmez.</p>
			</div>

			<?php if ( $gecmis ) : ?>
				<div class="wpgk-section">
					<h2>Karar verilmiş bulgular</h2>
					<table class="widefat striped">
						<thead><tr><th>Zaman</th><th>Bulgu</th><th>Karar</th></tr></thead>
						<tbody>
						<?php foreach ( $gecmis as $b ) : ?>
							<tr>
								<td><?php echo esc_html( self::zaman( $b['ilk'] ) ); ?></td>
								<td><?php echo esc_html( WPGK_Behavior_Analysis::ozet_metni( $b ) ); ?></td>
								<td><?php echo 'uygulandi' === $b['durum'] ? 'Kural uygulandı' : 'Yoksayıldı'; ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
