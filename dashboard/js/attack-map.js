$(document).ready(function() {
    var error = $('#attack-error');
    if (!$.fn.dataTable.isDataTable('#content-table')) {
        error.prop('hidden', false);
        return;
    }

    var rows = $('#content-table').DataTable().rows().nodes().toArray().filter(function(row) {
        return row.hasAttribute('data-attack-record');
    });
    var records = [];
    for (var i = 0; i < rows.length; i++) {
        var row = rows[i], attack;
        try {
            attack = JSON.parse(row.getAttribute('data-attack'));
        } catch (e) {
            error.prop('hidden', false);
            return;
        }
        if (!attack || !['tactics', 'techniques', 'invalid', 'requiredConnectors'].every(function(key) {
            return Array.isArray(attack[key]) && attack[key].every(function(value) {
                if (key !== 'requiredConnectors') {
                    return typeof value === 'string' && value.length > 0;
                }
                return value && typeof value.connectorId === 'string' &&
                    value.connectorId.length > 0 && Array.isArray(value.dataTypes) &&
                    value.dataTypes.every(function(dataType) {
                        return typeof dataType === 'string' && dataType.length > 0;
                    });
            });
        }) || !row.getAttribute('data-attack-repository') || !row.getAttribute('data-attack-source')) {
            error.prop('hidden', false);
            return;
        }
        records.push({
            name: $(row).find('td').first().text().trim(),
            repository: row.getAttribute('data-attack-repository'),
            source: row.getAttribute('data-attack-source'),
            tactics: attack.tactics,
            techniques: attack.techniques,
            invalid: attack.invalid,
            requiredConnectors: attack.requiredConnectors
        });
    }
    if (!records.length) {
        error.prop('hidden', false);
        return;
    }

    var tactic = '';
    var repository = $('#attack-repository'), technique = $('#attack-technique');
    var connector = $('#attack-connector');
    Array.from(new Set(records.map(function(record) { return record.repository; }))).sort().forEach(function(value) {
        repository.append($('<option>').val(value).text(value));
    });
    Array.from(new Set(records.flatMap(function(record) { return record.techniques; }))).sort().forEach(function(value) {
        technique.append($('<option>').val(value).text(value));
    });
    var connectorIds = Array.from(new Set(records.flatMap(function(record) {
        return record.requiredConnectors.map(function(item) { return item.connectorId; });
    }))).sort(function(a, b) { return a.localeCompare(b); });
    connectorIds.forEach(function(value) {
        var dataTypes = Array.from(new Set(records.flatMap(function(record) {
            return record.requiredConnectors.filter(function(item) {
                return item.connectorId === value;
            }).flatMap(function(item) { return item.dataTypes; });
        }))).sort(function(a, b) { return a.localeCompare(b); });
        connector.append($('<option>').val(value).text(
            value + (dataTypes.length ? ' (' + dataTypes.join(', ') + ')' : '')
        ));
    });
    connector.append($('<option>').val('__unspecified__').text('Not specified'));

    function render() {
        var selectedRepository = repository.val(), selectedTechnique = technique.val();
        var selectedConnector = connector.val();
        var inRepository = records.filter(function(record) {
            return !selectedRepository || record.repository === selectedRepository;
        });
        var relevant = inRepository.filter(function(record) {
            var matchesConnector = !selectedConnector ||
                (selectedConnector === '__unspecified__'
                    ? !record.requiredConnectors.length
                    : record.requiredConnectors.some(function(item) {
                        return item.connectorId === selectedConnector;
                    }));
            return matchesConnector && (!selectedTechnique || record.techniques.includes(selectedTechnique));
        });
        var matches = relevant.filter(function(record) {
            return !tactic || record.tactics.includes(tactic);
        });
        var mapped = inRepository.filter(function(record) {
            return record.tactics.length || record.techniques.length;
        }).length;
        var invalid = inRepository.filter(function(record) { return record.invalid.length; }).length;
        $('#attack-summary').text(inRepository.length + ' analyzed rule entries; ' + mapped +
            ' with tactic or valid-format technique metadata; ' + (inRepository.length - mapped) +
            ' without either; ' + invalid + ' with unrecognized technique ID format.');

        var counts = {};
        relevant.forEach(function(record) {
            record.tactics.forEach(function(value) { counts[value] = (counts[value] || 0) + 1; });
        });
        var names = Object.keys(counts).sort(function(a, b) {
            return counts[b] - counts[a] || a.localeCompare(b);
        });
        var tactics = $('#attack-tactics').empty();
        function button(label, value, count) {
            var control = $('<button type="button" class="attack-tactic">')
                .attr('aria-pressed', String(tactic === value))
                .append($('<span>').text(label), $('<strong>').text(count));
            control.on('click', function() { tactic = value; render(); });
            tactics.append(control);
        }
        button('All tactics', '', relevant.length);
        names.forEach(function(name) {
            button(name.replace(/([a-z])([A-Z])/g, '$1 $2'), name, counts[name]);
        });
        if (tactic && !counts[tactic]) {
            button(tactic.replace(/([a-z])([A-Z])/g, '$1 $2'), tactic, 0);
        }
        $('#attack-selection').text('Showing ' + matches.length + ' rule entries' +
            (selectedConnector ? ' with ' + (selectedConnector === '__unspecified__'
                ? 'no declared required connector' : 'required connector ' + selectedConnector) : '') +
            (tactic ? ' declaring ' + tactic : '') +
            (selectedTechnique ? ' and listing ' + selectedTechnique : '') + '.');

        var body = $('#attack-rules tbody').empty();
        matches.sort(function(a, b) { return a.name.localeCompare(b.name); }).forEach(function(record) {
            var tr = $('<tr>');
            tr.append($('<td>').append($('<a>').attr('href', record.source).text(record.name)));
            var requiredConnectors = record.requiredConnectors.map(function(item) {
                return item.connectorId + (item.dataTypes.length ? ' (' + item.dataTypes.join(', ') + ')' : '');
            }).join('; ');
            [record.repository, record.tactics.join(', '), record.techniques.join(', '),
                requiredConnectors, record.invalid.join(', ')]
                .forEach(function(value) { tr.append($('<td>').text(value || 'Not specified')); });
            body.append(tr);
        });
        if (!matches.length) {
            body.append($('<tr>').append($('<td colspan="6">').text('No rule entries match these filters.')));
        }
    }

    repository.add(technique).add(connector).on('change', render);
    $('#attack-reset').on('click', function() {
        repository.val('');
        technique.val('');
        connector.val('');
        tactic = '';
        render();
    });
    $('#attack-view').prop('hidden', false);
    render();
});
