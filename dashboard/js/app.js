/* Solutions Analyzer Interactive Docs */

$(document).ready(function() {
    var subFilters = {};
    var toolbarFilters = {};
    var toolbarConfig = {
        'solutions-table': {
            search: 'Search solutions',
            filters: [{column: 2, label: 'status', all: 'All statuses'}]
        },
        'connectors-table': {
            search: 'Search connector name or source path',
            filters: [{column: 2, label: 'status', all: 'All statuses'},
                {column: 6, label: 'origin', all: 'All origins'},
                {column: 4, label: 'collection method', all: 'All collection methods'}]
        },
        'tables-table': {
            search: 'Search tables',
            filters: [{column: 1, label: 'discovery source', all: 'All discovery sources'},
                {column: 2, label: 'category', all: 'All categories', separator: ','},
                {column: 5, label: 'Azure Monitor status', all: 'All Azure Monitor statuses'}]
        },
        'parsers-table': {
            search: 'Search parser name or source path',
            filters: [{column: 1, label: 'source', all: 'All sources'},
                {column: 3, label: 'table analysis', all: 'All table analysis statuses'}]
        },
        'asim-fields-table': {
            search: 'Search ASIM fields',
            filters: [{column: 2, label: 'field class', all: 'All field classes'},
                {column: 3, label: 'field type', all: 'All field types'}]
        },
        'asim-table': {
            search: 'Search ASIM parser, source path or table',
            filters: [{column: 2, label: 'parser type', all: 'All parser types'},
                {column: 3, label: 'product', all: 'All products'},
                {column: 5, label: 'table', all: 'All tables', separator: ';'}]
        }
    };
    var samples = window.microsoftSamples;
    var samplesValid = samples && Array.isArray(samples.items) && /^[0-9a-f]{40}$/.test(samples.commit) &&
        samples.items.every(function(item) {
            return item && typeof item.name === 'string' && item.name &&
                typeof item.type === 'string' && item.type && typeof item.path === 'string' &&
                item.path && !item.path.startsWith('/') && !item.path.split('/').includes('..');
        });

    function sampleLink(item) {
        var source = 'https://github.com/Azure/Azure-Sentinel/blob/' + samples.commit + '/' +
            item.path.split('/').map(encodeURIComponent).join('/');
        return $('<a>').attr('href', source).text(item.name);
    }

    function addSamplesToTable(type, tableId, badgeId) {
        if (!samplesValid) {
            $('#' + tableId).closest('.tab-pane').find('.samples-error').prop('hidden', false);
            return false;
        }
        var selected = samples.items.filter(function(item) { return item.type === type; });
        selected.forEach(function(item) {
            var row = $('<tr>');
            if (type === 'Data connector') {
                row.append($('<td>'), $('<td>').attr('data-search', item.name + ' ' + item.path).append(sampleLink(item)));
                ['Not checked', 'Not checked', 'Not analyzed', 'Not analyzed',
                    'Microsoft sample', 'Not analyzed'].forEach(function(value) {
                    row.append($('<td>').text(value));
                });
            } else {
                row.append($('<td>').attr('data-search', item.name + ' ' + item.path).append(sampleLink(item)));
                ['Microsoft sample', 'Not checked', 'Not analyzed'].forEach(function(value) {
                    row.append($('<td>').text(value));
                });
            }
            $('#' + tableId + ' tbody').append(row);
        });
        var total = $('#' + tableId + ' tbody tr').length;
        $('#' + badgeId + ', #' + tableId.replace('-table', '-total')).text(total);
        return true;
    }

    $.fn.dataTable.ext.search.push(function(settings, data, dataIndex) {
        var tableId = settings.nTable && settings.nTable.id;
        if (tableId === 'content-table') {
            var matches = [[1, '#content-type'], [2, '#content-repository'], [4, '#content-scope'], [5, '#content-mode']]
                .every(function(filter) {
                    var value = $(filter[1]).val();
                    return !value || String(data[filter[0]]).trim() === value;
                });
            if (!matches) return false;
            var tableName = $('#content-table-filter').val();
            var contentRow = settings.aoData[dataIndex] && settings.aoData[dataIndex].nTr;
            if (tableName && (!contentRow || JSON.parse(contentRow.getAttribute('data-tables')).indexOf(tableName) < 0)) return false;
        }
        if (toolbarFilters[tableId] && !toolbarFilters[tableId].every(function(filter) {
            var value = filter.select.val();
            if (!value) return true;
            var cell = String(data[filter.column] || '');
            var values = filter.separator ? cell.split(filter.separator) : [cell];
            return values.some(function(part) { return part.trim() === value; });
        })) return false;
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

    function setupToolbar(tableId, api) {
        var config = toolbarConfig[tableId];
        if (!config) return;
        var container = $(api.table().container());
        var controls = $('<div class="content-controls table-controls">');
        var search = $('<input type="search">').attr({
            placeholder: config.search, 'aria-label': config.search
        }).on('input', function() {
            api.search(this.value).draw();
            updateClearBtn(tableId, api);
        });
        controls.append(search);
        toolbarFilters[tableId] = [];
        config.filters.forEach(function(filter) {
            var values = new Set();
            api.rows().every(function() {
                var cell = $(this.node()).children('td').eq(filter.column).text().trim();
                var parts = filter.separator ? cell.split(filter.separator) : [cell];
                parts.forEach(function(part) {
                    if (part.trim()) values.add(part.trim());
                });
            });
            if (!values.size) return;
            var select = $('<select>').attr('aria-label', 'Filter ' + filter.label)
                .append($('<option>').val('').text(filter.all));
            Array.from(values).sort(function(a, b) { return a.localeCompare(b); })
                .forEach(function(value) { select.append($('<option>').val(value).text(value)); });
            select.on('change', function() {
                api.draw();
                updateClearBtn(tableId, api);
            });
            toolbarFilters[tableId].push({column: filter.column, separator: filter.separator, select: select});
            controls.append(select);
        });
        controls.append($('<button type="button" class="table-reset">').text('Reset'));
        container.prepend(controls);
        container.find('.dataTables_filter').hide();
    }

    // Initialize DataTables with per-column filters in header
    function initTable(tableId, extraOpts) {
        var opts = $.extend(true, {}, dtDefaults, extraOpts || {});
        opts.initComplete = function() {
            var api = this.api();
            setupToolbar(tableId, api);
            if (tableId === 'content-table') {
                [[1, '#content-type'], [4, '#content-scope']]
                    .forEach(function(filter) {
                        var values = new Set();
                        api.rows().every(function() {
                            var value = $(this.node()).children('td').eq(filter[0]).text().trim();
                            if (value) values.add(value);
                        });
                        Array.from(values).sort(function(a, b) { return a.localeCompare(b); })
                            .forEach(function(value) {
                                $(filter[1]).append($('<option>').val(value).text(value));
                            });
                    });
                $('#content-type, #content-repository, #content-scope, #content-mode, #content-table-filter').on('change', function() {
                    api.draw();
                    updateClearBtn(tableId, api);
                });
                $('#content-search').on('input', function() {
                    api.search(this.value).draw();
                    updateClearBtn(tableId, api);
                });
            }
            // Add per-column search inputs in the second header row
            $('#' + tableId + ' thead tr.filters th').each(function(i) {
                var column = api.column(i);
                if ($(this).data('filter') !== false) {
                    var input = $('<input type="text" class="column-filter" placeholder="Filter...">')
                        .appendTo($(this).empty())
                        .on('input keyup change clear', function() {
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
            function clearFilters() {
                api.search('');
                api.columns().every(function() { this.search(''); });
                $('#' + tableId + ' thead tr.filters input.column-filter').val('');
                $(api.table().container()).find('.dataTables_filter input').val('');
                $(api.table().container()).find('.table-controls input, .table-controls select').val('');
                if (tableId === 'content-table') {
                    $('#content-search, #content-type, #content-repository, #content-scope, #content-mode, #content-table-filter').val('');
                }
                resetSubfilter(tableId);
                api.draw();
                clearBar.removeClass('visible');
            }
            clearBar.find('.btn-clear-all').on('click', clearFilters);
            $(api.table().container()).find('.table-reset').on('click', clearFilters);
            if (tableId === 'content-table') $('#content-reset').on('click', clearFilters);
            $(api.table().container()).prepend(clearBar);

            // Also track global search changes
            $(api.table().container()).find('.dataTables_filter input').on('input keyup change clear', function() {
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
        var hasFilter = !!api.search() || !!(subFilters[tableId] && subFilters[tableId].value);
        if (!hasFilter) {
            api.columns().every(function() { if (this.search()) hasFilter = true; });
        }
        if (tableId === 'content-table') {
            hasFilter = hasFilter || !!($('#content-type').val() || $('#content-repository').val() ||
                $('#content-scope').val() || $('#content-mode').val() || $('#content-table-filter').val());
        }
        if (toolbarFilters[tableId]) {
            hasFilter = hasFilter || toolbarFilters[tableId].some(function(filter) {
                return !!filter.select.val();
            });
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
    if ($('#connectors-table').length && addSamplesToTable('Data connector', 'connectors-table', 'connectors-total-badge')) {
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

    function prepareContentMetadata() {
        var metadata = window.contentMetadata;
        var microsoftMetadata = window.microsoftContentMetadata;
        var personalIsoc = window.personalIsocMetadata;
        var rows = $('#content-table tbody tr');
        function validEvidence(record) {
            return record && ['detected', 'inferred', 'declared'].every(function(key) {
                return Array.isArray(record[key]) && record[key].every(function(value) { return typeof value === 'string'; });
            }) && typeof record.dynamic === 'boolean' && typeof record.mode === 'string';
        }
        if (!metadata || !personalIsoc || !/^[0-9a-f]{40}$/.test(personalIsoc.commit) ||
            !Array.isArray(personalIsoc.items) || personalIsoc.items.some(function(item) {
                return !validEvidence(item) || typeof item.name !== 'string' || !item.name ||
                    item.type !== 'ISOC Custom Detection' || typeof item.path !== 'string' ||
                    !item.path || item.path.startsWith('/') || item.path.split('/').includes('..');
            }) || !rows.length || rows.length !== Object.keys(metadata).length ||
            rows.toArray().some(function(row) {
                var link = row.querySelector('td a');
                return !link || !validEvidence(metadata[link.getAttribute('href')]);
            })) {
            $('#content-metadata-error').prop('hidden', false);
            $('#content-pane > .content-controls input, #content-pane > .content-controls select, #content-pane > .content-controls button').prop('disabled', true);
            return false;
        }
        if (!samplesValid || !microsoftMetadata || samples.items.some(function(item) {
            return item.analyzed && !validEvidence(microsoftMetadata[item.path]);
        })) {
            $('#microsoft-samples-error').prop('hidden', false);
            $('#content-pane > .content-controls input, #content-pane > .content-controls select, #content-pane > .content-controls button').prop('disabled', true);
            return false;
        }
        var headings = $('#content-table thead tr').first().children();
        $('<th>').text('Repository').insertBefore(headings.eq(2));
        $('<th>').text('Tables and evidence').insertBefore(headings.eq(2));
        $('<th>').text('Scope').insertBefore(headings.eq(2));
        $('<th>').text('Analysis').insertBefore(headings.eq(2));
        var filters = $('#content-table thead tr.filters').children();
        $('<th>').insertBefore(filters.eq(2));
        $('<th>').insertBefore(filters.eq(2));
        $('<th>').insertBefore(filters.eq(2));
        $('<th>').insertBefore(filters.eq(2));
        var allTables = new Set();
        function addEvidence(row, record) {
            var values = Array.from(new Set(record.detected.concat(record.inferred, record.declared)));
            values.forEach(function(value) { allTables.add(value); });
            row.attr('data-tables', JSON.stringify(values));
            var parts = [];
            [['Detected', 'detected'], ['Inferred', 'inferred'], ['Declared', 'declared']].forEach(function(pair) {
                if (record[pair[1]].length) parts.push(pair[0] + ': ' + record[pair[1]].join(', '));
            });
            if (record.dynamic) parts.push('Dynamic table arguments may be unresolved');
            $('<td>').text(parts.join('; ') || 'No tables identified').insertBefore(row.children('td').eq(3));
            return values;
        }
        function addAttack(row, record, repository, source) {
            row.attr('data-attack-record', 'true');
            if (record.attack) row.attr('data-attack', JSON.stringify(record.attack));
            row.attr('data-attack-repository', repository);
            row.attr('data-attack-source', source);
        }
        rows.each(function() {
            var cells = $(this).children('td');
            var record = metadata[cells.eq(0).find('a').attr('href')];
            $('<td>').text('urosbabic/sentinel-as-code').insertBefore(cells.eq(2));
            $('<td>').text(record.scope).insertBefore(cells.eq(2));
            $('<td>').text(record.mode).insertBefore(cells.eq(2));
            var values = addEvidence($(this), record);
            if ($(this).attr('data-content-type') === 'analytic_rule' && record.mode === 'Analyzed') {
                addAttack($(this), record, 'urosbabic/sentinel-as-code',
                    'https://github.com/urosbabic/sentinel-as-code/blob/' + personalIsoc.commit + '/' +
                    record.path.split('/').map(encodeURIComponent).join('/'));
            }
            cells.eq(0).attr('data-search', [
                cells.eq(0).text(), record.path, record.scope, 'urosbabic/sentinel-as-code'
            ].concat(values).join(' '));
        });
        personalIsoc.items.forEach(function(item) {
            var scope = item.path.substring(0, item.path.lastIndexOf('/'));
            var source = 'https://github.com/urosbabic/sentinel-as-code/blob/' + personalIsoc.commit + '/' +
                item.path.split('/').map(encodeURIComponent).join('/');
            var row = $('<tr>').attr('data-content-type', 'isoc_custom_detection');
            var first = $('<td>').append($('<a>').attr('href', source).text(item.name));
            row.append(first);
            [item.type, 'urosbabic/sentinel-as-code', scope, item.mode, 'Repository snapshot',
                'GitHub Only', 'Pinned source; query inspected.'].forEach(function(value) {
                row.append($('<td>').text(value));
            });
            var values = addEvidence(row, item);
            addAttack(row, item, 'urosbabic/sentinel-as-code', source);
            first.attr('data-search', [item.name, item.path, scope, 'urosbabic/sentinel-as-code'].concat(values).join(' '));
            $('#content-table tbody').append(row);
        });
        samples.items.forEach(function(item) {
            var scope = 'Microsoft / ' + item.path.substring(0, item.path.lastIndexOf('/'));
            var row = $('<tr>');
            if (item.type === 'ISOC Custom Detection') row.attr('data-content-type', 'isoc_custom_detection');
            if (item.type === 'ISOC Workbook') row.attr('data-content-type', 'isoc_workbook');
            var record = item.analyzed ? microsoftMetadata[item.path] : null;
            var first = $('<td>');
            first.append(sampleLink(item));
            row.append(first);
            [item.type, 'Azure/Azure-Sentinel (sample)', scope, record ? record.mode : 'Inventory only',
                'Microsoft sample', 'Microsoft sample', record ? 'Pinned source; query inspected.' : 'Source file; not analyzed.'].forEach(function(value) {
                row.append($('<td>').text(value));
            });
            var values = record ? addEvidence(row, record) : [];
            if (record && (item.type === 'Analytic Rule' || item.type === 'ISOC Custom Detection')) {
                addAttack(row, record, 'Azure/Azure-Sentinel (sample)', sampleLink(item).attr('href'));
            }
            if (!record) {
                row.attr('data-tables', '[]');
                $('<td>').text('Not analyzed').insertBefore(row.children('td').eq(3));
            }
            first.attr('data-search', [item.name, item.path, scope, 'Azure/Azure-Sentinel'].concat(values).join(' '));
            $('#content-table tbody').append(row);
        });
        Array.from(allTables).sort(function(a, b) { return a.localeCompare(b); }).forEach(function(value) {
            $('#content-table-filter').append($('<option>').val(value).text(value));
        });
        var allCount = rows.length + personalIsoc.items.length + samples.items.length;
        $('#content-total, #content-total-badge, #content-count-all').text(allCount);
        $('#content-count-isoc-detections').text(personalIsoc.items.length + samples.items.filter(function(item) {
            return item.type === 'ISOC Custom Detection';
        }).length);
        $('#content-count-isoc-workbooks').text(samples.items.filter(function(item) {
            return item.type === 'ISOC Workbook';
        }).length);
        return true;
    }

    // Content table
    if ($('#content-table').length && prepareContentMetadata()) {
        initTable('content-table', {
            order: [[0, 'asc']],
        });
    }

    // Parsers table
    if ($('#parsers-table').length && addSamplesToTable('Parser', 'parsers-table', 'parsers-total-badge')) {
        initTable('parsers-table', {
            order: [[0, 'asc']],
        });
    }

    function prepareAsimSamples() {
        var data = window.asimSamples;
        if (!data || !/^[0-9a-f]{40}$/.test(data.commit) || !Array.isArray(data.schemas) ||
            data.schemas.some(function(schema) {
                return !schema || !/^[A-Za-z0-9]+$/.test(schema.name) ||
                    !/^https:\/\/learn\.microsoft\.com\//.test(schema.docs) ||
                    !Array.isArray(schema.fields) || !Array.isArray(schema.parsers) ||
                    schema.fields.some(function(field) { return !Array.isArray(field) || field.length !== 6; }) ||
                    schema.parsers.some(function(parser) {
                        return !Array.isArray(parser) || parser.length !== 6 || typeof parser[5] !== 'string' ||
                            !parser[5].startsWith('Parsers/') || parser[5].split('/').includes('..');
                    });
            })) {
            $('#asim-samples-error').prop('hidden', false);
            return false;
        }
        var fieldsTotal = 0, parsersTotal = 0;
        var group = $('#asim-pane .subfilter-tabs');
        var references = $('#asim-pane .asim-schema-references');
        data.schemas.forEach(function(schema) {
            fieldsTotal += schema.fields.length;
            parsersTotal += schema.parsers.length;
            var button = $('<button type="button" class="nav-link" aria-pressed="false">')
                .attr({'data-filter-value': schema.name, 'data-count-fields': schema.fields.length,
                    'data-count-parsers': schema.parsers.length})
                .append(document.createTextNode(schema.name + ' '))
                .append($('<span class="badge tab-badge bg-primary" data-subfilter-count>').text(schema.fields.length));
            group.append($('<li class="nav-item" role="presentation">').append(button));
            var reference = $('<div class="schema-reference d-none">')
                .attr('data-asim-schema-reference', schema.name)
                .append($('<span class="schema-reference-item">').text(schema.name + ' · sample: ' +
                    schema.fields.length + ' fields · ' + schema.parsers.length + ' parsers'))
                .append($('<span class="schema-reference-item">').append(
                    $('<a>').attr('href', schema.docs).text('Microsoft schema documentation')));
            references.append(reference);
            schema.fields.forEach(function(field) {
                var row = $('<tr>').attr('data-asim-schema', schema.name);
                [schema.name].concat(field, ['', 'See Microsoft schema documentation']).forEach(function(value) {
                    row.append($('<td>').text(value));
                });
                row.append($('<td>').append($('<a>').attr('href', schema.docs).text('Microsoft Learn')));
                $('#asim-fields-table tbody').append(row);
            });
            schema.parsers.forEach(function(parser) {
                var row = $('<tr>').attr('data-asim-schema', schema.name);
                var url = 'https://github.com/Azure/Azure-Sentinel/blob/' + data.commit + '/' +
                    parser[5].split('/').map(encodeURIComponent).join('/');
                row.append($('<td>').attr('data-search', parser[0] + ' ' + parser[5])
                    .append($('<a>').attr('href', url).text(parser[0])));
                [schema.name, parser[1] === 'union' ? 'Unifying' : 'Source',
                    parser[2], parser[3], parser[4] || 'Not listed', 'Microsoft sample']
                    .forEach(function(value) { row.append($('<td>').text(value)); });
                $('#asim-table tbody').append(row);
            });
        });
        group.find('[data-filter-value=""]').attr({
            'data-count-fields': fieldsTotal, 'data-count-parsers': parsersTotal
        });
        group.find('[data-subfilter-count]').first().text(fieldsTotal);
        references.find('[data-asim-schema-reference=""] .schema-reference-item').first()
            .text('All schemas · sample: ' + fieldsTotal + ' fields · ' + parsersTotal + ' parsers');
        $('#asim-pane [data-asim-count-view="fields"]').text(fieldsTotal);
        $('#asim-pane [data-asim-count-view="parsers"], #asim-total-badge, #asim-total').text(parsersTotal);
        return true;
    }

    var asimReady = prepareAsimSamples();
    // ASIM table
    if ($('#asim-table').length && asimReady) {
        initTable('asim-table', {
            order: [[1, 'asc'], [2, 'asc'], [0, 'asc']],
        });
    }

    // Embedded ASIM fields table
    if ($('#asim-fields-table').length && asimReady) {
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
