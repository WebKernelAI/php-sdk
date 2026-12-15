<?php

namespace WebKernelAI\SDK\Security;

class TrustBadge
{
    public static function inject(string $html, string $siteDomain, array $options = []): string
    {
        if (empty($siteDomain) || stripos($html, '</body>') === false) {
            return $html;
        }

        $theme = htmlspecialchars($options['theme'] ?? 'dark', ENT_QUOTES, 'UTF-8');
        $variant = htmlspecialchars($options['variant'] ?? 'secured', ENT_QUOTES, 'UTF-8');
        $position = htmlspecialchars($options['position'] ?? 'right', ENT_QUOTES, 'UTF-8');
        $site = htmlspecialchars($siteDomain, ENT_QUOTES, 'UTF-8');

        $script = '<script src="https://cdn.webkernelai.com/badge.js" defer'
            . ' data-site="' . $site . '"'
            . ' data-theme="' . $theme . '"'
            . ' data-variant="' . $variant . '"'
            . ' data-position="' . $position . '"'
            . '></script>';

        return str_ireplace('</body>', $script . '</body>', $html);
    }
}
