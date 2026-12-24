<?php
/**
 * Test ortamı için mu-plugin. YALNIZCA wp-config.php içinde WPGK_TEST_LAB
 * tanımlıysa çalışır; gerçek bir siteye KOYMAYIN: bilerek açık uçlar içerir.
 */

if ( ! defined( 'ABSPATH' ) || ! defined( 'WPGK_TEST_LAB' ) || ! WPGK_TEST_LAB ) {
	return;
}

// Testler farklı ziyaretçi IP'lerini bu başlıkla taklit eder.
if ( ! empty( $_SERVER['HTTP_X_TEST_IP'] ) ) {
	$_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_TEST_IP'];
}

// Kullanıcı adı süzmesini gevşeten bir eklentiyi taklit eder.
if ( isset( $_POST['lab_ham'] ) ) {
	add_filter(
		'sanitize_user',
		function ( $ad, $ham ) {
			return $ham;
		},
		10,
		2
	);
}

// E-posta gönderilmez, konu satırı biriktirilir.
add_filter(
	'pre_wp_mail',
	function ( $sonuc, $p ) {
		file_put_contents( WP_CONTENT_DIR . '/lab-eposta.log', $p['subject'] . "\n", FILE_APPEND );
		return true;
	},
	10,
	2
);

// Dış ağ yerine sabit yanıt: çekirdek sürüm denetimi.
add_filter(
	'pre_http_request',
	function ( $sonuc, $arg, $url ) {
		if ( false !== strpos( $url, 'core/stable-check' ) ) {
			file_put_contents( WP_CONTENT_DIR . '/lab-ua.log', $arg['user-agent'] );
			return array( 'headers' => array(), 'body' => '{"7.0.1":"insecure","7.0.3":"insecure","7.2":"latest"}', 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => null );
		}
		return $sonuc;
	},
	10,
	3
);

// Açıklı eklentileri taklit eden uçlar.
add_action(
	'wp_loaded',
	function () {
		if ( isset( $_GET['lab_yazar'] ) ) { // author__not_in değerini denetlemeden sorguya veren tema.
			$q = new WP_Query( array( 'author__not_in' => wp_unslash( $_GET['lab_yazar'] ), 'fields' => 'ids' ) );
			wp_send_json( array( 'sql' => $q->request ) );
		}
		if ( isset( $_GET['lab_rol'] ) ) { // Yetki denetimi olmayan kullanıcı meta güncellemesi.
			global $wpdb;
			$anahtar = $wpdb->get_blog_prefix() . 'capabilities';
			$tur     = isset( $_GET['tur'] ) ? $_GET['tur'] : '';
			$deger   = array(
				'sifir' => array( 'administrator' => 0 ), // WordPress değere değil anahtara bakar.
				'yetki' => array( 'subscriber' => true, 'manage_options' => true, 'install_plugins' => true ),
			);
			update_user_meta( (int) $_GET['lab_rol'], 'buyuk' === $tur ? strtoupper( $anahtar ) : $anahtar, isset( $deger[ $tur ] ) ? $deger[ $tur ] : array( 'administrator' => true ) );
			clean_user_cache( (int) $_GET['lab_rol'] );
			wp_send_json( array( 'admin' => user_can( (int) $_GET['lab_rol'], 'manage_options' ) ) );
		}
		if ( isset( $_GET['lab_ekrol'] ) ) { // Yöneticiye ek rol ve ilgisiz bir kayıt yazan üyelik eklentisi.
			$k = new WP_User( (int) $_GET['lab_ekrol'] );
			$k->add_role( 'editor' );
			add_user_meta( $k->ID, 'LabUyelik', '1' );
			update_user_meta( $k->ID, 'LabUyelik', '2' );
			clean_user_cache( $k->ID );
			wp_send_json( array( 'admin' => user_can( $k->ID, 'manage_options' ), 'roller' => ( new WP_User( $k->ID ) )->roles ) );
		}
		if ( isset( $_GET['lab_kullanici'] ) ) { // Yetki denetimi olmayan hesap oluşturma.
			$id = wp_insert_user( array( 'user_login' => 'sahteadmin', 'user_pass' => wp_generate_password(), 'role' => 'administrator' ) );
			wp_send_json( array( 'id' => is_wp_error( $id ) ? 0 : $id ) );
		}
		if ( isset( $_GET['lab_secenek'] ) ) { // Yetki denetimi olmayan seçenek güncellemesi.
			update_option( 'users_can_register', 1 );
			update_option( 'default_role', 'administrator' );
			wp_send_json( array( get_option( 'users_can_register' ), get_option( 'default_role' ) ) );
		}
	}
);

// JWT / OAuth eklentisini taklit eder: başlıktaki kullanıcı oturum açmış sayılır.
add_filter(
	'determine_current_user',
	function ( $id ) {
		return empty( $_SERVER['HTTP_X_LAB_KIMLIK'] ) ? $id : (int) $_SERVER['HTTP_X_LAB_KIMLIK'];
	},
	30
);

// Erişim belirtecini rota adına yazan MCP eklentisini taklit eder (CVE-2025-11749).
add_action(
	'rest_api_init',
	function () {
		register_rest_route(
			'mcp/v1',
			'/labbelirtec0123456789/sse',
			array(
				'methods'             => 'GET',
				'permission_callback' => '__return_true',
				'callback'            => function () {
					return 'mcp-calisti';
				},
			)
		);
	}
);

// Yöneticinin tanıttığı ters proxy.
add_filter(
	'wpgk_guvenilir_proxyler',
	function ( $liste ) {
		$liste[] = '45.200.0.0/24';
		return $liste;
	}
);

// Ajan araçları.
if ( function_exists( 'wp_register_ability' ) ) {
	add_action(
		'wp_abilities_api_categories_init',
		function () {
			wp_register_ability_category( 'lab', array( 'label' => 'Lab', 'description' => 'Lab' ) );
		}
	);
	add_action(
		'wp_abilities_api_init',
		function () {
			foreach ( array( 'oku' => array( true, 'manage_options' ), 'ayar' => array( false, 'manage_options' ), 'yaz' => array( false, 'edit_posts' ) ) as $ad => $t ) {
				wp_register_ability(
					'lab/' . $ad,
					array(
						'label'               => $ad,
						'description'         => $ad,
						'category'            => 'lab',
						'permission_callback' => function () use ( $t ) {
							return current_user_can( $t[1] );
						},
						'execute_callback'    => function () use ( $ad ) {
							return 'calisti-' . $ad;
						},
						'output_schema'       => array( 'type' => 'string' ),
						'meta'                => array( 'show_in_rest' => true, 'annotations' => array( 'readonly' => $t[0] ) ),
					)
				);
			}
		}
	);
}

// Hiçbir yere bağlanmayan sahte AI modeli.
if ( function_exists( 'wp_ai_client_prompt' ) ) {
	add_action(
		'wp_loaded',
		function () {
			if ( ! isset( $_POST['lab_ai'] ) ) {
				return;
			}
			require_once WP_CONTENT_DIR . '/lab-model.php';
			WordPress\AiClient\AiClient::defaultRegistry()->registerProvider( 'WPGK_Lab_Provider' );
			$model = new WPGK_Lab_Model();
			$sonuc = wp_ai_client_prompt( wp_unslash( $_POST['lab_ai'] ) )->using_model( $model )->generate_text();
			wp_send_json( array( 'hata' => is_wp_error( $sonuc ) ? $sonuc->get_error_code() : '', 'metin' => is_wp_error( $sonuc ) ? '' : $sonuc, 'modele_ulasti' => WPGK_Lab_Model::$cagri ) );
		}
	);
}
