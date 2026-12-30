<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\BlockPage;

final class BlockPageTest extends TestCase {

	public function reasons() {
		return array(
			array( 'attack', 403, 'because it looks like an attack' ),
			array( 'address', 403, 'Your address was blocked' ),
			array( 'country', 403, 'the country your address belongs to' ),
			array( 'rate', 429, 'wait a few minutes' ),
		);
	}

	/** @dataProvider reasons */
	public function test_the_page_says_what_happened_and_what_to_do( $why, $status, $text ) {
		$texts = BlockPage::texts( $why );
		$html  = BlockPage::html( $why, $status, $texts, 'Example Shop' );
		$this->assertStringContainsString( $text, $html );
		$this->assertStringContainsString( '<h1>' . $texts['title'] . '</h1>', $html );
		$this->assertStringContainsString( '<title>' . $texts['title'] . ' - Example Shop</title>', $html );
		$this->assertStringContainsString( $texts['advice'], $html );
		$this->assertStringContainsString( '<b>' . $status . '</b>', $html );
	}

	/** @dataProvider reasons */
	public function test_the_translation_has_the_same_texts( $why ) {
		$this->assertSame( BlockPage::texts( $why ), BlockPage::translated( $why ) );
	}

	/** @dataProvider reasons */
	public function test_the_page_loads_nothing_links_nowhere_and_shows_no_credit( $why, $status ) {
		$html = BlockPage::html( $why, $status, BlockPage::texts( $why ), 'Example Shop' );
		$this->assertDoesNotMatchRegularExpression( '~https?:|//|url\(|@import|<(a|link|img|script|iframe)\b|towerhound|powered by~i', $html );
	}

	public function test_a_site_without_a_known_name_gets_no_empty_line() {
		$html = BlockPage::html( 'attack', 403, BlockPage::texts( 'attack' ) );
		$this->assertStringContainsString( '<title>Request blocked</title>', $html );
		$this->assertStringNotContainsString( 'class="site"', $html );
	}

	public function test_the_name_of_the_site_and_the_texts_are_escaped() {
		$texts          = BlockPage::texts( 'attack' );
		$texts['title'] = '<i>"';
		$html           = BlockPage::html( 'attack', 403, $texts, "<script>Tom & Jerry's\xff", 'ar" x="', true );
		$this->assertStringNotContainsString( '<script', $html );
		$this->assertStringNotContainsString( '<i>', $html );
		$this->assertStringContainsString( '&lt;script&gt;Tom &amp; Jerry', $html );
		$this->assertStringContainsString( '<html lang="ar&quot; x=&quot;" dir="rtl">', $html );
	}

	public function test_the_source_of_the_country_data_is_linked() {
		$html = BlockPage::html( 'country', 403, BlockPage::texts( 'country' ), '', 'en', false, array( 'name' => 'Data by <X>', 'url' => 'https://source.example/?a&b' ) );
		$this->assertStringContainsString( '<a href="https://source.example/?a&amp;b" rel="nofollow">Data by &lt;X&gt;</a>', $html );
	}
}
