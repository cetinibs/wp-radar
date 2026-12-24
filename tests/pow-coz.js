/**
 * assets/js/login-pow.js dosyasını sahte bir formla çalıştırıp bulduğu yanıtı yazar.
 * Kullanım: node tests/pow-coz.js "<soru>" <zorluk>
 */
'use strict';

const fs = require( 'fs' );
const path = require( 'path' );
const vm = require( 'vm' );

const answer = { value: '' };
const question = {
	value: process.argv[ 2 ],
	getAttribute: () => process.argv[ 3 ],
	form: {
		elements: { wpgk_pow_yanit: answer },
		querySelector: () => null,
		addEventListener: () => {},
	},
};

vm.runInNewContext( fs.readFileSync( path.join( __dirname, '../assets/js/login-pow.js' ), 'utf8' ), {
	document: { querySelectorAll: () => [ question ] },
	HTMLFormElement: function () {},
	setTimeout,
	Date,
	Math,
} );

process.on( 'exit', () => process.stdout.write( answer.value ) );
