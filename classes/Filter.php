<?php
#-------------------------------------------------------
# Copyright (C) 2019 The Trustees of Indiana University
# SPDX-License-Identifier: BSD-3-Clause
#-------------------------------------------------------

namespace IU\RedCapEtlModule;

/**
 * Class for filtering/escaping user input.
 */
class Filter
{
    public static $allowedHelpTags = [
        'a', 'b', 'blockquote', 'em',
        'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
        'hr', 'i', 'li', 'ol', 'p', 'pre', 'strong',
        'table', 'tbody', 'td', 'th', 'thead', 'tr',
        'ul'
    ];
        
    /**
     * Escape text for displaying as HTML.
     * This method only works within REDCap context.
     *
     * @param string $value the text to display.
     */
    public static function escapeForHtml($value)
    {
        return \REDCap::escapeHtml($value);
    }
    
    public static function escapeForHtmlAttribute($value)
    {
        return htmlspecialchars($value, ENT_QUOTES);
    }

    /**
     * Escape value for use as URL parameters.
     */
    public static function escapeForUrlParameter($value)
    {
        return urlencode($value);
    }
    
    public static function escapeForJavaScriptInDoubleQuotes($value)
    {
        # REDCap's JavaScript escape function for double quotes
        return js_escape2($value);
    }
    
    public static function escapeForMysql($value)
    {
        return db_escape($value);
    }
    
    public static function stripTags($value)
    {
        return trim(strip_tags($value));
    }

    public static function stripTagsArrayRecursive($values)
    {
        $newValues = $values;
        foreach ($values as $key => $value) {
            if (is_array($value)) {
                $newValues[$key] = self::stripTagsArrayRecursive($values[$key]);
            } else {
                $newValues[$key] = trim(strip_tags($value));
            }
        }
        return $newValues;
    }
    
    public function isEmail($value)
    {
        return filter_var($value, FILTER_VALIDATE_EMAIL);
    }
    
    public function isUrl($value)
    {
        return filter_var($value, FILTER_VALIDATE_URL);
    }
    
    public function sanitizeInt($value)
    {
        return filter_var($value, FILTER_SANITIZE_NUMBER_INT);
    }
    
    /**
     * Removes tags and invalid characters for labels
     * (internal string values used for submit buttons, etc.).
     */
    public function sanitizeLabel($value)
    {
        $flags = FILTER_FLAG_STRIP_LOW | FILTER_FLAG_STRIP_HIGH | FILTER_FLAG_STRIP_BACKTICK;
        return filter_var($value, FILTER_SANITIZE_STRING, $flags);
    }
    
    /**
     * Removes invalid characters for internal button labels.
     */
    public function sanitizeButtonLabel($value)
    {
        $value = preg_replace('/([^a-zA-Z0-9_\- .])/', '', $value);
        return $value;
    }
    
    /**
     * Removes tags and invalid characters for strings.
     */
    public function sanitizeString($value)
    {
        $flags = FILTER_FLAG_STRIP_LOW;
        return filter_var($value, FILTER_SANITIZE_STRING, $flags);
    }
    
    /**
     * Removes all tags except allowed tags, removes all attributes on allowed
     * tags, and permits only valid http/https href attributes on "a" tags.
     */
    public static function sanitizeHelp($text)
    {
        $text = (string) $text;
        if ($text === '') {
            return '';
        }

        $dom = new \DOMDocument();
        $previousErrorState = libxml_use_internal_errors(true);
        $wrapperId = '__etl_help_root__';
        $dom->loadHTML(
            '<?xml encoding="utf-8" ?><html><body><div id="' . $wrapperId . '">' . $text . '</div></body></html>',
            LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD
        );
        libxml_clear_errors();
        libxml_use_internal_errors($previousErrorState);

        $body = $dom->getElementsByTagName('body')->item(0);
        if ($body === null) {
            return '';
        }

        // Move any sibling nodes emitted after an unmatched closing </div> back into the wrapper.
        $root = null;
        foreach ($body->childNodes as $child) {
            if ($child->nodeType === XML_ELEMENT_NODE && $child->getAttribute('id') === $wrapperId) {
                $root = $child;
                break;
            }
        }
        if ($root === null) {
            $target = $body;
        } else {
            $siblings = [];
            foreach ($body->childNodes as $child) {
                if ($child !== $root) {
                    $siblings[] = $child;
                }
            }
            foreach ($siblings as $sibling) {
                $root->appendChild($sibling);
            }
            $target = $root;
        }

        self::sanitizeHelpNode($target, true);

        $output = '';
        foreach ($target->childNodes as $child) {
            $output .= $dom->saveHTML($child);
        }
        return $output;
    }

    /**
     * Recursively enforces the tag and attribute allowlist on a DOM subtree.
     */
    private static function sanitizeHelpNode(\DOMNode $node, $isRoot = false)
    {
        $dropWithChildren = ['script', 'style', 'iframe', 'object', 'embed', 'svg', 'math'];
        $allowedTags = array_map('strtolower', self::$allowedHelpTags);

        $children = [];
        foreach ($node->childNodes as $child) {
            $children[] = $child;
        }
        foreach ($children as $child) {
            self::sanitizeHelpNode($child, false);
        }

        if ($isRoot) {
            return;
        }

        if ($node->nodeType === XML_TEXT_NODE) {
            return;
        }

        if ($node->nodeType !== XML_ELEMENT_NODE) {
            if ($node->parentNode !== null) {
                $node->parentNode->removeChild($node);
            }
            return;
        }

        $tag = strtolower($node->nodeName);
        if (in_array($tag, $dropWithChildren, true)) {
            if ($node->parentNode !== null) {
                $node->parentNode->removeChild($node);
            }
            return;
        }

        if (!in_array($tag, $allowedTags, true)) {
            $parent = $node->parentNode;
            if ($parent !== null) {
                while ($node->firstChild !== null) {
                    $parent->insertBefore($node->firstChild, $node);
                }
                $parent->removeChild($node);
            }
            return;
        }

        $safeHref = null;
        if ($tag === 'a' && $node->hasAttributes()) {
            $href = trim($node->getAttribute('href'));
            if ($href !== ''
                && preg_match('#^https?://#i', $href) === 1
                && preg_match('/[\x00-\x20\x7f]/', $href) !== 1
                && filter_var($href, FILTER_VALIDATE_URL) !== false) {
                $safeHref = $href;
            }
        }

        if ($node->hasAttributes()) {
            $attrNames = [];
            foreach ($node->attributes as $attr) {
                $attrNames[] = $attr->nodeName;
            }
            foreach ($attrNames as $attrName) {
                $node->removeAttribute($attrName);
            }
        }

        if ($tag === 'a' && $safeHref !== null) {
            $node->setAttribute('href', $safeHref);
        }
    }
    
    public static function getAllowedHelpTagsString()
    {
        $isFirstTag = true;
        $tagString = '';
        foreach (self::$allowedHelpTags as $tag) {
            if ($isFirstTag) {
                $isFirstTag = false;
            } else {
                $tagString .= ', ';
            }
            $tagString .= '<'.$tag.'>';
        }
        return $tagString;
    }
}
