/**
 * CK Radar Security: login proof-of-work.
 *
 * Finds a number n for which SHA-256( question + ":" + n ) starts with the requested
 * number of zero bits. Runs in short slices so the page stays responsive. A plain
 * SHA-256 is included because crypto.subtle is not available on non-HTTPS pages.
 */
( function () {
	'use strict';

	var K = [];
	( function () {
		var n = 2, i, prime;
		while ( K.length < 64 ) {
			prime = true;
			for ( i = 2; i * i <= n; i++ ) {
				if ( n % i === 0 ) {
					prime = false;
					break;
				}
			}
			if ( prime ) {
				K.push( ( ( Math.pow( n, 1 / 3 ) % 1 ) * 4294967296 ) | 0 );
			}
			n++;
		}
	}() );

	function rotr( x, n ) {
		return ( x >>> n ) | ( x << ( 32 - n ) );
	}

	// Returns the first 32 bits of SHA-256 for an ASCII string.
	function sha256First( text ) {
		var h = [ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ];
		var len = text.length;
		var words = new Array( ( ( ( len + 8 ) >> 6 ) + 1 ) * 16 ).fill( 0 );
		var w = new Array( 64 );
		var i, j, a, b, c, d, e, f, g, k, t1, t2, s0, s1;

		for ( i = 0; i < len; i++ ) {
			words[ i >> 2 ] |= text.charCodeAt( i ) << ( 24 - ( i % 4 ) * 8 );
		}
		words[ len >> 2 ] |= 0x80 << ( 24 - ( len % 4 ) * 8 );
		words[ words.length - 1 ] = len * 8;

		for ( i = 0; i < words.length; i += 16 ) {
			a = h[ 0 ]; b = h[ 1 ]; c = h[ 2 ]; d = h[ 3 ];
			e = h[ 4 ]; f = h[ 5 ]; g = h[ 6 ]; k = h[ 7 ];
			for ( j = 0; j < 64; j++ ) {
				if ( j < 16 ) {
					w[ j ] = words[ i + j ];
				} else {
					s0 = rotr( w[ j - 15 ], 7 ) ^ rotr( w[ j - 15 ], 18 ) ^ ( w[ j - 15 ] >>> 3 );
					s1 = rotr( w[ j - 2 ], 17 ) ^ rotr( w[ j - 2 ], 19 ) ^ ( w[ j - 2 ] >>> 10 );
					w[ j ] = ( w[ j - 16 ] + s0 + w[ j - 7 ] + s1 ) | 0;
				}
				t1 = ( k + ( rotr( e, 6 ) ^ rotr( e, 11 ) ^ rotr( e, 25 ) ) + ( ( e & f ) ^ ( ~e & g ) ) + K[ j ] + w[ j ] ) | 0;
				t2 = ( ( rotr( a, 2 ) ^ rotr( a, 13 ) ^ rotr( a, 22 ) ) + ( ( a & b ) ^ ( a & c ) ^ ( b & c ) ) ) | 0;
				k = g; g = f; f = e; e = ( d + t1 ) | 0;
				d = c; c = b; b = a; a = ( t1 + t2 ) | 0;
			}
			h[ 0 ] = ( h[ 0 ] + a ) | 0; h[ 1 ] = ( h[ 1 ] + b ) | 0;
			h[ 2 ] = ( h[ 2 ] + c ) | 0; h[ 3 ] = ( h[ 3 ] + d ) | 0;
			h[ 4 ] = ( h[ 4 ] + e ) | 0; h[ 5 ] = ( h[ 5 ] + f ) | 0;
			h[ 6 ] = ( h[ 6 ] + g ) | 0; h[ 7 ] = ( h[ 7 ] + k ) | 0;
		}
		return h[ 0 ] >>> 0;
	}

	function start( question ) {
		var form = question.form;
		var answer = form.elements.wpgk_pow_yanit;
		var status = form.querySelector( '.wpgk-pow' );
		var bits = parseInt( question.getAttribute( 'data-zorluk' ), 10 );
		var prefix = question.value + ':';
		var n = 0;
		var waiting = false;

		form.addEventListener( 'submit', function ( event ) {
			if ( ! answer.value ) {
				event.preventDefault();
				waiting = true;
			}
		} );

		function slice() {
			var end = Date.now() + 40;
			while ( Date.now() < end ) {
				for ( var i = 0; i < 200; i++ ) {
					// Up to 22 leading zero bits, so the first 32 bits are enough.
					if ( sha256First( prefix + n ) >>> ( 32 - bits ) === 0 ) {
						answer.value = String( n );
						if ( status ) {
							status.hidden = true;
						}
						if ( waiting ) {
							// The submit button may be named "submit", which hides form.submit().
							HTMLFormElement.prototype.submit.call( form );
						}
						return;
					}
					n++;
				}
			}
			setTimeout( slice, 0 );
		}
		slice();
	}

	var questions = document.querySelectorAll( 'input[name="wpgk_pow_soru"]' );
	for ( var q = 0; q < questions.length; q++ ) {
		start( questions[ q ] );
	}
}() );
