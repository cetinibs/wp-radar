<?php
/**
 * Test için hiçbir yere bağlanmayan AI modeli (yalnızca lab-mu.php yükler).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use WordPress\AiClient\Messages\DTO\MessagePart;
use WordPress\AiClient\Messages\DTO\ModelMessage;
use WordPress\AiClient\Providers\Contracts\ModelMetadataDirectoryInterface;
use WordPress\AiClient\Providers\Contracts\ProviderAvailabilityInterface;
use WordPress\AiClient\Providers\Contracts\ProviderInterface;
use WordPress\AiClient\Providers\DTO\ProviderMetadata;
use WordPress\AiClient\Providers\Enums\ProviderTypeEnum;
use WordPress\AiClient\Providers\Models\Contracts\ModelInterface;
use WordPress\AiClient\Providers\Models\DTO\ModelConfig;
use WordPress\AiClient\Providers\Models\DTO\ModelMetadata;
use WordPress\AiClient\Providers\Models\DTO\SupportedOption;
use WordPress\AiClient\Providers\Models\Enums\CapabilityEnum;
use WordPress\AiClient\Providers\Models\Enums\OptionEnum;
use WordPress\AiClient\Providers\Models\TextGeneration\Contracts\TextGenerationModelInterface;
use WordPress\AiClient\Results\DTO\Candidate;
use WordPress\AiClient\Results\DTO\GenerativeAiResult;
use WordPress\AiClient\Results\DTO\TokenUsage;
use WordPress\AiClient\Results\Enums\FinishReasonEnum;

class WPGK_Lab_Provider implements ProviderInterface {

	public static function metadata(): ProviderMetadata {
		return new ProviderMetadata( 'lab', 'Lab', ProviderTypeEnum::cloud() );
	}

	public static function model( string $modelId, ?ModelConfig $modelConfig = null ): ModelInterface {
		return new WPGK_Lab_Model();
	}

	public static function availability(): ProviderAvailabilityInterface {
		return new class() implements ProviderAvailabilityInterface {
			public function isConfigured(): bool {
				return true;
			}
		};
	}

	public static function modelMetadataDirectory(): ModelMetadataDirectoryInterface {
		return new class() implements ModelMetadataDirectoryInterface {
			public function listModelMetadata(): array {
				return array( $this->getModelMetadata( 'lab' ) );
			}
			public function hasModelMetadata( string $modelId ): bool {
				return 'lab' === $modelId;
			}
			public function getModelMetadata( string $modelId ): ModelMetadata {
				return ( new WPGK_Lab_Model() )->metadata();
			}
		};
	}
}

class WPGK_Lab_Model implements ModelInterface, TextGenerationModelInterface {

	public static $cagri = 0;

	private $ayar;

	public function __construct() {
		$this->ayar = new ModelConfig();
	}

	public function metadata(): ModelMetadata {
		return new ModelMetadata( 'lab', 'Lab', array( CapabilityEnum::textGeneration() ), array( new SupportedOption( OptionEnum::inputModalities() ), new SupportedOption( OptionEnum::outputModalities() ) ) );
	}

	public function providerMetadata(): ProviderMetadata {
		return WPGK_Lab_Provider::metadata();
	}

	public function setConfig( ModelConfig $config ): void {
		$this->ayar = $config;
	}

	public function getConfig(): ModelConfig {
		return $this->ayar;
	}

	public function generateTextResult( array $prompt ): GenerativeAiResult {
		self::$cagri++;
		$aday = new Candidate( new ModelMessage( array( new MessagePart( 'lab-yanit' ) ) ), FinishReasonEnum::stop() );
		return new GenerativeAiResult( 'lab', array( $aday ), new TokenUsage( 1, 1, 2 ), $this->providerMetadata(), $this->metadata() );
	}
}
