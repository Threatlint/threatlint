'use strict';

/**
 * Stands in for html-minifier-terser, which Docusaurus and html-webpack-plugin ask for: a page is written as it is.
 * No release of that package fixes GHSA-8hjf-fpv2-qp3w and the four advisories beside it, and its patched
 * successor cannot be loaded with require(). For Docusaurus it only shortened the inline scripts of a page.
 */
exports.minify = async html => html;
