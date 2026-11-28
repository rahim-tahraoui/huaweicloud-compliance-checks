#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys

from colorama import Fore, Style
from colorama import init as colorama_init

from huaweicloud_compliance.config.config import (
    csv_file_suffix,
    get_available_compliance_frameworks,
    html_file_suffix,
    json_ocsf_file_suffix,
    sarif_file_suffix,
)
from huaweicloud_compliance.lib.banner import print_banner
from huaweicloud_compliance.lib.check.check import (
    exclude_checks_to_run,
    exclude_services_to_run,
    execute_checks,
    list_categories,
    list_checks_json,
    list_fixers,
    list_resource_groups,
    list_services,
    load_custom_checks_metadata,
    parse_checks_from_file,
    parse_checks_from_folder,
    print_categories,
    print_checks,
    print_compliance_frameworks,
    print_compliance_requirements,
    print_fixers,
    print_resource_groups,
    print_services,
    remove_custom_checks_module,
    run_fixer,
)
from huaweicloud_compliance.lib.check.checks_loader import load_checks_to_execute
from huaweicloud_compliance.lib.check.compliance import update_checks_metadata_with_compliance
from huaweicloud_compliance.lib.check.compliance_models import (
    Compliance,
    get_bulk_compliance_frameworks_universal,
)
from huaweicloud_compliance.lib.check.custom_checks_metadata import (
    parse_custom_checks_metadata_file,
    update_checks_metadata,
)
from huaweicloud_compliance.lib.check.models import CheckMetadata
from huaweicloud_compliance.lib.cli.parser import ComplianceArgumentParser
from huaweicloud_compliance.lib.logger import logger, set_logging_config
from huaweicloud_compliance.lib.network.ssrf import SKIP_OUTBOUND_CHECK_ENV
from huaweicloud_compliance.lib.outputs.compliance.compliance import (
    display_compliance_table,
    process_universal_compliance_frameworks,
)
from huaweicloud_compliance.lib.outputs.compliance.generic.generic import GenericCompliance
from huaweicloud_compliance.lib.outputs.csv.csv import CSV
from huaweicloud_compliance.lib.outputs.finding import Finding
from huaweicloud_compliance.lib.outputs.html.html import HTML
from huaweicloud_compliance.lib.outputs.ocsf.ocsf import OCSF
from huaweicloud_compliance.lib.outputs.outputs import extract_findings_statistics
from huaweicloud_compliance.lib.outputs.sarif.sarif import SARIF
from huaweicloud_compliance.lib.outputs.summary_table import display_summary_table
from huaweicloud_compliance.providers.common.provider import Provider
from huaweicloud_compliance.providers.huaweicloud.models import HuaweiCloudOutputOptions


def main():
    # On the CLI the operator supplies the target themselves, so the outbound host
    # check defends nothing and would refuse their own private network. setdefault,
    # so an operator who set the variable explicitly keeps their choice.
    os.environ.setdefault(SKIP_OUTBOUND_CHECK_ENV, "true")

    # Parse Arguments
    # Refactor(CLI)
    parser = ComplianceArgumentParser()
    args = parser.parse()

    # Save Arguments
    provider = args.provider
    checks = args.check
    excluded_checks = args.excluded_check
    excluded_checks_file = args.excluded_checks_file
    excluded_services = args.excluded_service
    services = args.service
    categories = args.category
    resource_groups = args.resource_group
    checks_file = args.checks_file
    checks_folder = args.checks_folder
    severities = args.severity
    compliance_framework = args.compliance
    custom_checks_metadata_file = args.custom_checks_metadata_file
    default_execution = (
        not checks
        and not services
        and not categories
        and not resource_groups
        and not excluded_checks
        and not excluded_services
        and not severities
        and not checks_file
        and not checks_folder
    )

    if args.no_color:
        colorama_init(strip=True)

    if not args.no_banner:
        legend = args.verbose or getattr(args, "fixer", None)
        print_banner(legend, provider)

    # We treat the compliance framework as another output format
    if compliance_framework:
        args.output_formats.extend(compliance_framework)
    # If no input compliance framework, set all, unless a specific service or check is input.
    elif default_execution:
        args.output_formats.extend(get_available_compliance_frameworks(provider))

    # Set Logger configuration
    set_logging_config(args.log_level, args.log_file, args.only_logs)

    if args.list_services:
        print_services(list_services(provider))
        sys.exit()

    if args.list_fixer:
        print_fixers(list_fixers(provider))
        sys.exit()

    # Load checks metadata
    logger.debug("Loading checks metadata from .metadata.json files")
    bulk_checks_metadata = CheckMetadata.get_bulk(provider)

    # Load custom checks metadata before validation
    if checks_folder:
        custom_folder_metadata = load_custom_checks_metadata(checks_folder)
        bulk_checks_metadata.update(custom_folder_metadata)

    if args.list_categories:
        print_categories(list_categories(bulk_checks_metadata))
        sys.exit()

    if args.list_resource_groups:
        print_resource_groups(list_resource_groups(bulk_checks_metadata))
        sys.exit()

    bulk_compliance_frameworks = {}
    # Load compliance frameworks
    logger.debug("Loading compliance frameworks from .json files")

    universal_frameworks = {}

    bulk_compliance_frameworks = Compliance.get_bulk(provider)
    # Complete checks metadata with the compliance framework specification
    bulk_checks_metadata = update_checks_metadata_with_compliance(
        bulk_compliance_frameworks, bulk_checks_metadata
    )
    # Load universal compliance frameworks for new rendering pipeline
    universal_frameworks = get_bulk_compliance_frameworks_universal(provider)

    # Update checks metadata if the --custom-checks-metadata-file is present
    custom_checks_metadata = None
    if custom_checks_metadata_file:
        custom_checks_metadata = parse_custom_checks_metadata_file(
            provider, custom_checks_metadata_file
        )
        bulk_checks_metadata = update_checks_metadata(
            bulk_checks_metadata, custom_checks_metadata
        )

    if args.list_compliance:
        all_frameworks = {**bulk_compliance_frameworks, **universal_frameworks}
        print_compliance_frameworks(all_frameworks)
        sys.exit()
    if args.list_compliance_requirements:
        all_frameworks = {**bulk_compliance_frameworks, **universal_frameworks}
        print_compliance_requirements(all_frameworks, args.list_compliance_requirements)
        sys.exit()

    # Load checks to execute
    checks_to_execute = load_checks_to_execute(
        bulk_checks_metadata=bulk_checks_metadata,
        bulk_compliance_frameworks=bulk_compliance_frameworks,
        checks_file=checks_file,
        check_list=checks,
        service_list=services,
        severities=severities,
        compliance_frameworks=compliance_framework,
        categories=categories,
        resource_groups=resource_groups,
        provider=provider,
        list_checks=getattr(args, "list_checks", False)
        or getattr(args, "list_checks_json", False),
        universal_frameworks=universal_frameworks,
    )

    # if --list-checks-json, dump a json file and exit
    if args.list_checks_json:
        print(list_checks_json(provider, sorted(checks_to_execute)))
        sys.exit()

    # If -l/--list-checks passed as argument, print checks to execute and quit
    if args.list_checks:
        print_checks(provider, sorted(checks_to_execute), bulk_checks_metadata)
        sys.exit()

    # Provider to scan
    Provider.init_global_provider(args)
    global_provider = Provider.get_global_provider()

    # Print Provider Credentials
    if not args.only_logs:
        global_provider.print_credentials()

    # --registry-list: listing already printed during provider init, exit
    if getattr(global_provider, "_listing_only", False):
        sys.exit()

    # Import custom checks from folder
    if checks_folder:
        custom_checks = parse_checks_from_folder(global_provider, checks_folder)
        # Workaround to be able to execute custom checks alongside all checks if nothing is explicitly set
        if (
            not checks_file
            and not checks
            and not services
            and not severities
            and not compliance_framework
            and not categories
        ):
            checks_to_execute.update(custom_checks)

    # Exclude checks if -e/--excluded-checks
    if excluded_checks:
        checks_to_execute = exclude_checks_to_run(
            checks_to_execute, excluded_checks
        )

    # Exclude checks if --excluded-checks-file
    if excluded_checks_file:
        excluded_checks_from_file = parse_checks_from_file(
            excluded_checks_file, provider
        )
        checks_to_execute = exclude_checks_to_run(
            checks_to_execute, list(excluded_checks_from_file)
        )

    # Exclude services if --excluded-services
    if excluded_services:
        checks_to_execute = exclude_services_to_run(
            checks_to_execute, excluded_services, provider
        )

    # Once the provider is set and we have the eventual checks based on the resource identifier,
    # it is time to check what The tool's checks are going to be executed
    checks_from_resources = (
        global_provider.get_checks_to_execute_by_audit_resources()
    )
    # Intersect checks from resources with checks to execute so we only run the checks that apply to the resources with the specified ARNs or tags
    if getattr(args, "resource_arn", None) or getattr(args, "resource_tag", None):
        checks_to_execute = checks_to_execute.intersection(checks_from_resources)

    # Sort final check list
    checks_to_execute = sorted(checks_to_execute)

    # Setup Output Options
    output_options = HuaweiCloudOutputOptions(
        args, bulk_checks_metadata, global_provider.identity
    )

    # Execute checks
    findings = []

    if len(checks_to_execute):
        findings = execute_checks(
            checks_to_execute,
            global_provider,
            custom_checks_metadata,
            args.config_file,
            output_options,
        )
    else:
        logger.error(
            "There are no checks to execute. Please, check your input arguments"
        )

    # Fixer
    if output_options.fixer:
        print(f"{Style.BRIGHT}\nRunning Fixer, please wait...{Style.RESET_ALL}")
        # Check if there are any FAIL findings
        if any("FAIL" in finding.status for finding in findings):
            fixed_findings = run_fixer(findings)
            if not fixed_findings:
                print(
                    f"{Style.BRIGHT}{Fore.RED}\nThere were findings to fix, but the fixer failed or it is not implemented for those findings yet. {Style.RESET_ALL}\n"
                )
            else:
                print(
                    f"{Style.BRIGHT}{Fore.GREEN}\n{fixed_findings} findings fixed!{Style.RESET_ALL}\n"
                )
        else:
            print(f"{Style.BRIGHT}{Fore.GREEN}\nNo findings to fix!{Style.RESET_ALL}\n")
        sys.exit()

    # Outputs
    # TODO: this part is needed since the checks generates a Check_Report_XXX and the output uses Finding
    # This will be refactored for the outputs generate directly the Finding
    finding_outputs = []
    for finding in findings:
        try:
            finding_outputs.append(
                Finding.generate_output(global_provider, finding, output_options)
            )
        except Exception:
            continue

    # Extract findings stats
    stats = extract_findings_statistics(finding_outputs)

    generated_outputs = {"regular": [], "compliance": []}

    if args.output_formats:
        for mode in args.output_formats:
            filename = (
                f"{output_options.output_directory}/{output_options.output_filename}"
            )
            if mode == "csv":
                csv_output = CSV(
                    findings=finding_outputs,
                    file_path=f"{filename}{csv_file_suffix}",
                )
                generated_outputs["regular"].append(csv_output)
                # Write CSV Finding Object to file
                csv_output.batch_write_data_to_file()

            if mode == "json-ocsf":
                json_output = OCSF(
                    findings=finding_outputs,
                    file_path=f"{filename}{json_ocsf_file_suffix}",
                )
                generated_outputs["regular"].append(json_output)
                json_output.batch_write_data_to_file()
            if mode == "html":
                html_output = HTML(
                    findings=finding_outputs,
                    file_path=f"{filename}{html_file_suffix}",
                )
                generated_outputs["regular"].append(html_output)
                html_output.batch_write_data_to_file(
                    provider=global_provider, stats=stats
                )
            if mode == "sarif":
                sarif_output = SARIF(
                    findings=finding_outputs,
                    file_path=f"{filename}{sarif_file_suffix}",
                )
                generated_outputs["regular"].append(sarif_output)
                sarif_output.batch_write_data_to_file()

    # Compliance Frameworks
    # Source the framework listing from the union of `bulk_compliance_frameworks`
    # and `universal_frameworks` so universal-only frameworks (e.g.
    # `huaweicloud_compliance/compliance/csa_ccm_4.0.json`) — which `Compliance.get_bulk(provider)`
    # does not load — still reach `process_universal_compliance_frameworks` below.
    # The provider-specific block subtracts the names handled by the universal
    # processor so the legacy per-provider handlers only see frameworks that the
    # bulk loader actually resolved.
    input_compliance_frameworks = set(output_options.output_modes).intersection(
        set(bulk_compliance_frameworks.keys()) | set(universal_frameworks.keys())
    )

    # ── Universal compliance frameworks (provider-agnostic) ──
    universal_processed = process_universal_compliance_frameworks(
        input_compliance_frameworks=input_compliance_frameworks,
        universal_frameworks=universal_frameworks,
        finding_outputs=finding_outputs,
        output_directory=output_options.output_directory,
        output_filename=output_options.output_filename,
        provider=provider,
        generated_outputs=generated_outputs,
    )
    input_compliance_frameworks -= universal_processed

    for compliance_name in input_compliance_frameworks:
        filename = (
            f"{output_options.output_directory}/compliance/"
            f"{output_options.output_filename}_{compliance_name}.csv"
        )
        generic_compliance = GenericCompliance(
            findings=finding_outputs,
            compliance=bulk_compliance_frameworks[compliance_name],
            file_path=filename,
        )
        generated_outputs["compliance"].append(generic_compliance)
        generic_compliance.batch_write_data_to_file()

    # Display summary table
    if not args.only_logs:
        display_summary_table(
            findings,
            global_provider,
            output_options,
        )
        # Only display compliance table if there are findings (not all MANUAL) and it is a default execution
        if (
            findings and not all(finding.status == "MANUAL" for finding in findings)
        ) and default_execution:
            compliance_overview = False
            if not compliance_framework:
                compliance_framework = get_available_compliance_frameworks(provider)
                if (
                    compliance_framework
                ):  # If there are compliance frameworks, print compliance overview
                    compliance_overview = True
            for compliance in sorted(compliance_framework):
                # Display compliance table
                display_compliance_table(
                    findings,
                    bulk_checks_metadata,
                    compliance,
                    output_options.output_filename,
                    output_options.output_directory,
                    compliance_overview,
                    universal_frameworks=universal_frameworks,
                    provider=provider,
                    output_formats=args.output_formats,
                )
            if compliance_overview:
                print(
                    f"\nDetailed compliance results are in {Fore.YELLOW}{output_options.output_directory}/compliance/{Style.RESET_ALL}\n"
                )

    # If custom checks were passed, remove the modules
    if checks_folder:
        remove_custom_checks_module(checks_folder, provider)

    # If there are failed findings exit code 3, except if -z is input
    if (
        not args.ignore_exit_code_3
        and stats["total_fail"] > 0
        and not stats["all_fails_are_muted"]
    ):
        sys.exit(3)


if __name__ == "__main__":
    main()
