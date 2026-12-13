<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Writing CSV exports safely, in one place.
 *
 * The exports contain text that visitors and other accounts control: request
 * addresses, user agents, post titles, the snippet a scan matched. Opened in
 * a spreadsheet, a cell that starts with = + - or @ is run as a formula.
 *
 * Until 1.1.43 each export had its own guard, or none: the scan-findings
 * export had none, and the other two looked only at the very first character
 * (a leading space was enough to get past) and used fputcsv()'s default
 * escape character, with which a backslash before a quote ended the cell
 * early and let the rest of the text start a new one.
 */
class Csv {

    /**
     * One cell, made safe to open in a spreadsheet: a value that would be read
     * as a formula gets a leading apostrophe, which spreadsheets show as text.
     *
     * @param mixed $value
     */
    public static function cell( $value ): string {
        $s = is_scalar( $value ) ? (string) $value : '';
        // = + - @, and their full-width forms, which spreadsheets in some
        // languages read the same way.
        return 1 === preg_match( '/^[\s\x00]*(?:[=+\-@]|\xEF\xBC\x9D|\xEF\xBC\x8B|\xEF\xBC\x8D|\xEF\xBC\xA0)/', $s ) || 1 === preg_match( '/^[\t\r]/', $s ) ? "'" . $s : $s;
    }

    /**
     * Write one row. Every cell goes through cell() and is quoted; quotes
     * are escaped by doubling only (no escape character), which is what
     * spreadsheets expect.
     *
     * @param resource $handle
     * @param array    $row
     */
    public static function put( $handle, array $row ): void {
        // Every cell in quotes. fputcsv() quotes only where a comma file
        // needs it, and a spreadsheet set to split at semicolons then cuts
        // "x;=1+1" in two and runs the second half.
        $cells = array_map(
            static fn( $value ): string => '"' . str_replace( '"', '""', self::cell( $value ) ) . '"',
            $row
        );
        fwrite( $handle, implode( ',', $cells ) . "\n" );
    }
}
