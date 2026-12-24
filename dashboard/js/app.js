/* Solutions Analyzer Interactive Docs */

$(document).ready(function() {
    var subFilters = {};

    $.fn.dataTable.ext.search.push(function(settings, data, dataIndex) {
        var tableId = settings.nTable && settings.nTable.id;
        var filter = subFilters[tableId];
        if (!filter || !filter.value) return true;
        var row = settings.aoData[dataIndex] && settings.aoData[dataIndex].nTr;
        return !!(row && row.getAttribute(filter.attribute) === filter.value);
    });

    function tableIdsForGroup(group) {
        var ids = String(group.attr('data-table-ids') || group.attr('data-table-id') || '');
        return ids.split(',').map(function(value) { return value.trim(); }).filter(Boolean);
    }

    function groupForTable(tableId) {
        return $('.subfilter-tabs').filter(function() {
            return tableIdsForGroup($(this)).indexOf(tableId) !== -1;
        }).first();
    }

    function updateAsimReference(group, value) {
        if (!group.closest('#asim-pane').length) return;
        group.closest('#asim-pane').find('[data-asim-schema-reference]').each(function() {
            $(this).toggleClass('d-none', String($(this).attr('data-asim-schema-reference')) !== value);
        });
    }

    function activeSubfilterValue(group) {
        return String(group.find('.nav-link.active').attr('data-filter-value') || '');
    }

    function updateSubfilterCounts(group) {
        var view = String(group.attr('data-count-view') || '');
        if (!view) return;
        group.find('[data-subfilter-count]').each(function() {
            var button = $(this).closest('.nav-link');
            $(this).text(String(button.attr('data-count-' + view) || 0));
        });
    }

    function updateAsimViewCounts(group, value) {
        if (!group.closest('#asim-pane').length) return;
        var selected = group.find('.nav-link[data-filter-value="' + value + '"]');
        group.closest('#asim-pane').find('[data-asim-count-view]').each(function() {
            var view = String($(this).attr('data-asim-count-view'));
            $(this).text(String(selected.attr('data-count-' + view) || 0));
        });
    }

    function resetSubfilter(tableId) {
        var group = groupForTable(tableId);
        if (!group.length) return;
        group.find('.nav-link').removeClass('active').attr('aria-pressed', 'false');
        group.find('[data-filter-value=""]').addClass('active').attr('aria-pressed', 'true');
        tableIdsForGroup(group).forEach(function(id) {
            subFilters[id] = {
                attribute: 'data-' + group.data('row-attribute'),
                value: ''
            };
            if ($.fn.dataTable.isDataTable('#' + id)) {
                var table = $('#' + id).DataTable();
                table.draw();
                updateClearBtn(id, table);
            }
        });
        updateAsimReference(group, '');
        updateAsimViewCounts(group, '');
        var docsLink = group.closest('.subfilter-toolbar').find('[data-subfilter-doc-link]');
        var allHref = group.find('[data-filter-value=""]').attr('data-filter-href');
        if (docsLink.length && allHref) docsLink.attr('href', allHref);
    }

    // Common DataTable config
    var dtDefaults = {
        pageLength: 50,
        lengthMenu: [[25, 50, 100, -1], [25, 50, 100, "All"]],
        order: [],
        autoWidth: false,
        deferRender: true,
        stateSave: false,
        orderCellsTop: true,
        dom: '<"row"<"col-sm-6"li><"col-sm-6"f>>rtip',
        language: {
            search: "Quick filter:",
            lengthMenu: "Show _MENU_ rows",
            info: "Showing _START_-_END_ of _TOTAL_",
            emptyTable: "No matching records",
        }
    };

    // Initialize DataTables with per-column filters in header
    function initTable(tableId, extraOpts) {
        var opts = $.extend(true, {}, dtDefaults, extraOpts || {});
        opts.initComplete = function() {
            var api = this.api();
            // Add per-column search inputs in the second header row
            $('#' + tableId + ' thead tr.filters th').each(function(i) {
                var column = api.column(i);
                if ($(this).data('filter') !== false) {
                    var input = $('<input type="text" class="column-filter" placeholder="Filter...">')
                        .appendTo($(this).empty())
                        .on('keyup change clear', function() {
                            if (column.search() !== this.value) {
                                column.search(this.value).draw();
                            }
                            updateClearBtn(tableId, api);
                        });
                }
            });

            // Add "Clear All Filters" bar above the table
            var clearBar = $(
                '<div class="clear-filters-bar">' +
                '<span class="clear-label">Filters are active</span>' +
                '<button class="btn-clear-all" title="Clear all filters">✕ Clear All Filters</button>' +
                '</div>'
            );
            clearBar.find('.btn-clear-all').on('click', function() {
                api.search('');
                api.columns().every(function() { this.search(''); });
                $('#' + tableId + ' thead tr.filters input.column-filter').val('');
                $(api.table().container()).find('.dataTables_filter input').val('');
                resetSubfilter(tableId);
                api.draw();
                clearBar.removeClass('visible');
            });
            $(api.table().container()).prepend(clearBar);

            // Also track global search changes
            $(api.table().container()).find('.dataTables_filter input').on('keyup change clear', function() {
                updateClearBtn(tableId, api);
            });

            // Show button if any filters are active on load (from saved state)
            updateClearBtn(tableId, api);

            // Hide loading overlay
            $('#loading').fadeOut(200);
        };
        return $('#' + tableId).DataTable(opts);
    }

    // Show/hide the Clear All Filters bar based on whether any filters are active
    function updateClearBtn(tableId, api) {
        var hasFilter = !!api.search();
        if (!hasFilter) {
            api.columns().every(function() { if (this.search()) hasFilter = true; });
        }
        $(api.table().container()).find('.clear-filters-bar').toggleClass('visible', hasFilter);
    }

    // Solutions table
    if ($('#solutions-table').length) {
        initTable('solutions-table', {
            order: [[1, 'asc']],
            columnDefs: [
                { targets: 0, orderable: false, searchable: false, width: '40px' },
                { targets: [7,8,9], className: 'text-center' },
                { targets: 6, className: 'text-center' },
            ]
        });
    }

    // Connectors table
    if ($('#connectors-table').length) {
        initTable('connectors-table', {
            order: [[1, 'asc']],
            columnDefs: [
                { targets: 0, orderable: false, searchable: false, width: '40px' },
                { targets: [7], className: 'text-center' },
            ]
        });
    }

    // Tables table
    if ($('#tables-table').length) {
        initTable('tables-table', {
            order: [[0, 'asc']],
            columnDefs: [
                { targets: [3,4], className: 'text-center' },
            ]
        });
    }

    // Content table
    if ($('#content-table').length) {
        initTable('content-table', {
            order: [[0, 'asc']],
        });
    }

    // Parsers table
    if ($('#parsers-table').length) {
        initTable('parsers-table', {
            order: [[0, 'asc']],
        });
    }

    // ASIM table
    if ($('#asim-table').length) {
        initTable('asim-table', {
            order: [[1, 'asc'], [2, 'asc'], [0, 'asc']],
        });
    }

    // Embedded ASIM fields table
    if ($('#asim-fields-table').length) {
        initTable('asim-fields-table', {
            order: [[0, 'asc'], [1, 'asc']],
            columnDefs: [
                { targets: 8, className: 'col-desc' },
            ]
        });
    }

    // Second-level Content/ASIM filters are composed alongside DataTables searches.
    $(document).on('click', '.subfilter-tabs .nav-link', function() {
        var group = $(this).closest('.subfilter-tabs');
        var tableIds = tableIdsForGroup(group);
        group.find('.nav-link').removeClass('active').attr('aria-pressed', 'false');
        $(this).addClass('active').attr('aria-pressed', 'true');
        var value = String($(this).attr('data-filter-value') || '');
        tableIds.forEach(function(tableId) {
            subFilters[tableId] = {
                attribute: 'data-' + group.data('row-attribute'),
                value: value
            };
            if ($.fn.dataTable.isDataTable('#' + tableId)) {
                var table = $('#' + tableId).DataTable();
                table.draw();
                updateClearBtn(tableId, table);
            }
        });
        updateAsimReference(group, value);
        updateAsimViewCounts(group, value);
    });

    // Tab switching - use Bootstrap's tab events
    $('button[data-bs-toggle="tab"]').on('shown.bs.tab', function(e) {
        // Adjust DataTable columns on tab show (fixes width issues)
        $.fn.dataTable.tables({ visible: true, api: true }).columns.adjust();
        var id = $(e.target).attr('id');  // e.g. 'connectors-tab'
        var asimView = $(e.target).attr('data-asim-view');
        if (asimView) {
            var asimGroup = $(e.target).closest('#asim-pane').find('.subfilter-tabs').first();
            asimGroup.attr('data-count-view', asimView);
            updateSubfilterCounts(asimGroup);
            updateAsimViewCounts(asimGroup, activeSubfilterValue(asimGroup));
        }
        if (id && $(e.target).closest('#mainTabs').length) {
            history.replaceState(null, '', '#' + id.replace('-tab', ''));
        }
    });

    // Activate tab from URL hash
    function activateTabFromHash() {
        var hash = window.location.hash.replace('#', '');
        if (hash) {
            var tabBtn = document.getElementById(hash + '-tab');
            if (tabBtn) {
                bootstrap.Tab.getOrCreateInstance(tabBtn).show();
            }
        }
    }
    // On initial page load
    activateTabFromHash();
    // On hash change (same-page navigation)
    $(window).on('hashchange', activateTabFromHash);
    // On bfcache restoration (back/forward navigation)
    window.addEventListener('pageshow', function(e) {
        if (e.persisted) activateTabFromHash();
    });

    // Click-to-filter: clicking a cell value filters that column
    // Skip if the click target is a link (let it navigate normally)
    $(document).on('click', 'table.dataTable tbody td', function(e) {
        if ($(e.target).closest('a').length) return;
        var table = $(this).closest('table').DataTable();
        var colIdx = table.cell(this).index().column;
        // Get the text content (strip HTML tags)
        var text = $(this).text().trim();
        if (!text || text === '?' || text === '0') return;
        // Don't filter on numeric-only cells or logo columns
        var th = $($(this).closest('table').find('thead tr.filters th')[colIdx]);
        if (th.data('filter') === false) return;
        // Set the column filter
        var input = th.find('input.column-filter');
        if (input.length) {
            input.val(text).trigger('change');
        }
    });
});
