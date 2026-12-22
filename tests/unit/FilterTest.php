<?php
#-------------------------------------------------------
# Copyright (C) 2019 The Trustees of Indiana University
# SPDX-License-Identifier: BSD-3-Clause
#-------------------------------------------------------

namespace IU\RedCapEtlModule;

use PHPUnit\Framework\TestCase;

class FilterTest extends TestCase
{
    public function testCreate()
    {
        $filter = new Filter();
        $this->assertNotNull($filter);
    }

    public function testEscapeForHtmlAttribute()
    {
        $text = 'test';
        $escapedText = Filter::escapeForHtmlAttribute($text);
        $this->assertEquals($text, $escapedText);
    }

    public function testSanitizeInt()
    {
        $text = '123<scrtip>alert("xss");</script>';
        $sanitizedText = Filter::sanitizeInt($text);
        $expectedResult = '123';
        $this->assertEquals($expectedResult, $sanitizedText, 'Sanitized int check');
    }


    public function testStripTags()
    {
        $text = '<b>This is a test</b>';
        $filteredText = Filter::stripTags($text);
        $this->assertEquals('This is a test', $filteredText, 'Scalar test');
    }

    public function testStripTagsArray()
    {
        $post = [
            'prop1' => '<b>test</b>',
            'prop2' => [
                'prop2_1' => '<i>test21</i>',
                'prop2_2' => [
                    'prop3_1' => '<p>test31</p>', 'prop3_2' => '<em>test32</em>'
                ]
            ]
        ];

        $filteredPost = Filter::stripTagsArrayRecursive($post);

        $expectedPost = [
            'prop1' => 'test',
            'prop2' => [
                'prop2_1' => 'test21',
                'prop2_2' => [
                    'prop3_1' => 'test31', 'prop3_2' => 'test32'
                ]
            ]
        ];

        $this->assertEquals($expectedPost, $filteredPost, 'Array test');
    }

    public function testSanitizeHelpStripsEventHandlersAndDangerousTags()
    {
        $input = '<p onclick="alert(1)" style="color:red">Hello <b onmouseover=alert(2)>world</b></p>'
            . '<script>alert(3)</script><style>body{display:none}</style>'
            . '<iframe src="https://evil.example">x</iframe><svg onload="alert(4)"></svg>'
            . '<object data="x"></object><embed src="x"><math><mtext>x</mtext></math>';
        $this->assertEquals('<p>Hello <b>world</b></p>', Filter::sanitizeHelp($input));
    }

    public function testSanitizeHelpAllowsSafeMarkupAndValidLinks()
    {
        $input = '<ul><li class="x">Item</li></ul>'
            . '<a onclick="evil()" href="https://example.com/path?a=1">https</a> '
            . '<a href="http://example.org" target="_blank">http</a> '
            . '<a href="javascript:alert(1)">js</a> '
            . '<a href="data:text/html,<script>alert(1)</script>">data</a>';
        $expected = '<ul><li>Item</li></ul>'
            . '<a href="https://example.com/path?a=1">https</a> '
            . '<a href="http://example.org">http</a> '
            . '<a>js</a> '
            . '<a>data</a>';
        $this->assertEquals($expected, Filter::sanitizeHelp($input));
    }

    public function testSanitizeHelpUnwrapsDisallowedContainersAndPreservesUtf8()
    {
        $input = '<div><span>Café — naïve</span></div>';
        $this->assertEquals('Café — naïve', Filter::sanitizeHelp($input));
        $this->assertEquals('', Filter::sanitizeHelp(''));
    }

    public function testSanitizeHelpPreservesContentAfterUnmatchedClosingDiv()
    {
        $input = '<p>First</p></div><p>Second</p>';
        $this->assertEquals('<p>First</p><p>Second</p>', Filter::sanitizeHelp($input));

        $withScript = '<p>First</p></div><script>alert(1)</script><p onclick="x()">Second</p>';
        $this->assertEquals('<p>First</p><p>Second</p>', Filter::sanitizeHelp($withScript));
    }
}
