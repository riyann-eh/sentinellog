# Convert Deliverables Script
# Converts Markdown files to PDF and PowerPoint formats

param(
    [switch]$Report,
    [switch]$Presentation,
    [switch]$All
)

$ErrorActionPreference = "Stop"

# Colors for output
function Write-Success { param($msg) Write-Host "✓ $msg" -ForegroundColor Green }
function Write-Info { param($msg) Write-Host "ℹ $msg" -ForegroundColor Cyan }
function Write-Error-Custom { param($msg) Write-Host "✗ $msg" -ForegroundColor Red }

# Check if pandoc is installed
function Test-Pandoc {
    try {
        $null = pandoc --version
        return $true
    }
    catch {
        return $false
    }
}

# Main conversion function
function Convert-Deliverables {
    Write-Info "SentinelLog Deliverables Converter"
    Write-Host ""

    # Check for pandoc
    if (-not (Test-Pandoc)) {
        Write-Error-Custom "Pandoc is not installed!"
        Write-Host ""
        Write-Host "Please install Pandoc from: https://pandoc.org/installing.html" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "Quick install options:" -ForegroundColor Yellow
        Write-Host "  - Chocolatey: choco install pandoc" -ForegroundColor Gray
        Write-Host "  - Scoop: scoop install pandoc" -ForegroundColor Gray
        Write-Host "  - Direct download: https://github.com/jgm/pandoc/releases" -ForegroundColor Gray
        Write-Host ""
        exit 1
    }

    Write-Success "Pandoc is installed"
    Write-Host ""

    $docsPath = Join-Path $PSScriptRoot "..\docs"
    $reportMd = Join-Path $docsPath "FINAL_REPORT_FOR_PROFESSOR.md"
    $presentationMd = Join-Path $docsPath "PRESENTATION.md"
    $reportPdf = Join-Path $docsPath "FINAL_REPORT.pdf"
    $presentationPptx = Join-Path $docsPath "PRESENTATION.pptx"

    # Determine what to convert
    $convertReport = $Report -or $All
    $convertPresentation = $Presentation -or $All

    if (-not $convertReport -and -not $convertPresentation) {
        Write-Host "Usage:" -ForegroundColor Yellow
        Write-Host "  .\convert_deliverables.ps1 -Report           # Convert report to PDF"
        Write-Host "  .\convert_deliverables.ps1 -Presentation     # Convert presentation to PPTX"
        Write-Host "  .\convert_deliverables.ps1 -All              # Convert both"
        Write-Host ""
        exit 0
    }

    # Convert Report
    if ($convertReport) {
        Write-Info "Converting report to PDF..."
        
        if (-not (Test-Path $reportMd)) {
            Write-Error-Custom "Report markdown file not found: $reportMd"
            exit 1
        }

        try {
            pandoc $reportMd `
                -o $reportPdf `
                --toc `
                --toc-depth=2 `
                -V geometry:margin=1in `
                -V fontsize=11pt `
                -V colorlinks=true `
                -V linkcolor=blue `
                -V urlcolor=blue `
                --pdf-engine=xelatex 2>$null

            if ($LASTEXITCODE -ne 0) {
                # Try without xelatex if it fails
                Write-Info "Retrying with default PDF engine..."
                pandoc $reportMd `
                    -o $reportPdf `
                    --toc `
                    --toc-depth=2 `
                    -V geometry:margin=1in `
                    -V fontsize=11pt `
                    -V colorlinks=true `
                    -V linkcolor=blue `
                    -V urlcolor=blue
            }

            Write-Success "Report converted successfully!"
            Write-Host "   Output: $reportPdf" -ForegroundColor Gray
            Write-Host ""
        }
        catch {
            Write-Error-Custom "Failed to convert report: $_"
            Write-Host ""
            Write-Host "Troubleshooting:" -ForegroundColor Yellow
            Write-Host "  1. Ensure pandoc is properly installed"
            Write-Host "  2. Try installing MiKTeX or TinyTeX for PDF generation"
            Write-Host "  3. Check the markdown file for syntax errors"
            Write-Host ""
            exit 1
        }
    }

    # Convert Presentation
    if ($convertPresentation) {
        Write-Info "Converting presentation to PowerPoint..."
        
        if (-not (Test-Path $presentationMd)) {
            Write-Error-Custom "Presentation markdown file not found: $presentationMd"
            exit 1
        }

        try {
            pandoc $presentationMd `
                -o $presentationPptx `
                -t pptx

            Write-Success "Presentation converted successfully!"
            Write-Host "   Output: $presentationPptx" -ForegroundColor Gray
            Write-Host ""
        }
        catch {
            Write-Error-Custom "Failed to convert presentation: $_"
            Write-Host ""
            Write-Host "Troubleshooting:" -ForegroundColor Yellow
            Write-Host "  1. Ensure pandoc is properly installed"
            Write-Host "  2. Check the markdown file for syntax errors"
            Write-Host ""
            exit 1
        }
    }

    # Summary
    Write-Host "═══════════════════════════════════════════════" -ForegroundColor Green
    Write-Success "Conversion Complete!"
    Write-Host "═══════════════════════════════════════════════" -ForegroundColor Green
    Write-Host ""

    if ($convertReport) {
        Write-Host "📄 Report PDF:" -ForegroundColor Cyan
        Write-Host "   $reportPdf"
        Write-Host "   Size: $((Get-Item $reportPdf).Length / 1KB | ForEach-Object {$_.ToString('N0')}) KB"
        Write-Host ""
    }

    if ($convertPresentation) {
        Write-Host "🎤 Presentation PPTX:" -ForegroundColor Cyan
        Write-Host "   $presentationPptx"
        Write-Host "   Size: $((Get-Item $presentationPptx).Length / 1KB | ForEach-Object {$_.ToString('N0')}) KB"
        Write-Host ""
    }

    Write-Host "Next Steps:" -ForegroundColor Yellow
    Write-Host "  1. Open the generated files and verify formatting"
    Write-Host "  2. Update placeholder text (name, ID, dates, etc.)"
    Write-Host "  3. Add screenshots to presentation if needed"
    Write-Host "  4. Review content for accuracy"
    Write-Host ""
    Write-Host "Good luck with your submission! 🎓" -ForegroundColor Green
}

# Run the conversion
Convert-Deliverables
