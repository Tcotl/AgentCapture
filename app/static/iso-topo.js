/* Shared 2.5D isometric hardware SVG primitives & architectural zone panels.
 * Uses CSS custom properties (--iso-*) so both light and dark AgentCapture
 * themes render in native system colors with crisp 3D depth.
 */
(function (global) {
  'use strict';

  var NS = 'http://www.w3.org/2000/svg';

  function isoEl(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    if (attrs) {
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) {
          e.setAttribute(k, attrs[k]);
        }
      }
    }
    if (parent) parent.appendChild(e);
    return e;
  }

  /**
   * Inject shared SVG <defs> driven by CSS custom properties (--iso-*),
   * so switching data-theme="light" / dark recolors the grid, zones and glows.
   */
  function ensureIsoDefs(svg, prefix) {
    prefix = prefix || 'iso';
    var defs = svg.querySelector('defs[data-iso-defs="' + prefix + '"]');
    if (defs) return defs;
    defs = isoEl('defs', { 'data-iso-defs': prefix });
    svg.insertBefore(defs, svg.firstChild);

    // 68x34 isometric diamond grid
    var pat = isoEl('pattern', {
      id: prefix + '-grid',
      width: '68',
      height: '34',
      patternUnits: 'userSpaceOnUse',
    }, defs);
    isoEl('path', {
      d: 'M 0 0 L 68 34 M 68 0 L 0 34',
      fill: 'none',
      stroke: 'var(--iso-grid-line)',
      'stroke-width': '0.9',
    }, pat);

    // Crisp soft glow filter
    var flt = isoEl('filter', {
      id: prefix + '-glow',
      x: '-30%', y: '-30%', width: '160%', height: '160%',
    }, defs);
    isoEl('feGaussianBlur', { stdDeviation: '1.8', result: 'blur' }, flt);
    var m = isoEl('feMerge', {}, flt);
    isoEl('feMergeNode', { in: 'blur' }, m);
    isoEl('feMergeNode', { in: 'SourceGraphic' }, m);

    function addZoneGrad(name) {
      var g = isoEl('linearGradient', {
        id: prefix + '-zone-' + name,
        x1: '0%', y1: '0%', x2: '100%', y2: '100%',
      }, defs);
      isoEl('stop', { offset: '0%', 'stop-color': 'var(--iso-zone-' + name + '-a)' }, g);
      isoEl('stop', { offset: '100%', 'stop-color': 'var(--iso-zone-' + name + '-b)' }, g);
    }
    ['blue', 'slate', 'amber', 'crimson', 'emerald'].forEach(addZoneGrad);

    var hitGlow = isoEl('radialGradient', {
      id: prefix + '-hit-glow', cx: '50%', cy: '50%', r: '50%',
    }, defs);
    isoEl('stop', { offset: '0%', 'stop-color': 'var(--iso-hit-glow)', 'stop-opacity': '0.28' }, hitGlow);
    isoEl('stop', { offset: '60%', 'stop-color': 'var(--iso-hit-glow)', 'stop-opacity': '0.08' }, hitGlow);
    isoEl('stop', { offset: '100%', 'stop-color': 'var(--iso-hit-glow)', 'stop-opacity': '0' }, hitGlow);

    var shadow = isoEl('radialGradient', {
      id: prefix + '-shadow', cx: '50%', cy: '50%', r: '50%',
    }, defs);
    isoEl('stop', { offset: '0%', 'stop-color': 'var(--iso-shadow)', 'stop-opacity': '0.42' }, shadow);
    isoEl('stop', { offset: '100%', 'stop-color': 'var(--iso-shadow)', 'stop-opacity': '0' }, shadow);

    return defs;
  }

  /**
   * 2.5D isometric hardware SVG markup centered at (0, 0).
   * Faces use --iso-hw-top / --iso-hw-top-hi / --iso-hw-left / --iso-hw-right
   * / --iso-hw-stroke / --iso-hw-sub so both light & dark themes stay cohesive.
   */
  function isoIconMarkup(kind, accentOverride) {
    var topFill = 'var(--iso-hw-top)';
    var topHi = 'var(--iso-hw-top-hi)';
    var leftFill = 'var(--iso-hw-left)';
    var rightFill = 'var(--iso-hw-right)';
    var stroke = 'var(--iso-hw-stroke)';
    var strokeHi = 'var(--iso-hw-stroke-hi)';
    var subStroke = 'var(--iso-hw-sub)';
    var led;

    switch (kind) {
      case 'gateway-red':
      case 'gateway-cyan':
        led = accentOverride || (kind === 'gateway-red' ? 'var(--danger, #f43f5e)' : 'var(--theme-accent, #3b82f6)');
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-16 24,-4 0,8 -24,-4" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="-24,-4 0,8 0,18 -24,6" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="24,-4 0,8 0,18 24,6" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M -7,-4 L 7,-4 M 0,-8 L 0,0" stroke="' + led + '" stroke-width="1.7" stroke-linecap="round"/>' +
            '<circle cx="-13" cy="5" r="1.6" fill="' + led + '"/>' +
            '<circle cx="-8" cy="7.5" r="1.2" fill="' + subStroke + '"/>' +
          '</g>'
        );

      case 'internet-hub':
        led = accentOverride || 'var(--theme-accent, #3b82f6)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-10 26,3 0,16 -26,3" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="-26,3 0,16 0,22 -26,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="26,3 0,16 0,22 26,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<circle cx="0" cy="-12" r="15" fill="' + topHi + '" stroke="' + led + '" stroke-width="1.25"/>' +
            '<ellipse cx="0" cy="-12" rx="15" ry="5.5" fill="none" stroke="' + led + '" stroke-opacity="0.55" stroke-width="0.9"/>' +
            '<ellipse cx="0" cy="-12" rx="6.5" ry="15" fill="none" stroke="' + led + '" stroke-opacity="0.55" stroke-width="0.9"/>' +
            '<line x1="-13" y1="-18" x2="13" y2="-18" stroke="' + led + '" stroke-opacity="0.32" stroke-width="0.8"/>' +
            '<line x1="-13" y1="-6" x2="13" y2="-6" stroke="' + led + '" stroke-opacity="0.32" stroke-width="0.8"/>' +
            '<circle cx="5" cy="-15" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'k8s-worker':
        led = accentOverride || 'var(--theme-accent, #3b82f6)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-10 22,1 0,12 -22,1" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="-22,1 0,12 0,22 -22,11" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="22,1 0,12 0,22 22,11" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="0,-25 19,-15.5 0,-6 -19,-15.5" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1.05"/>' +
            '<polygon points="-19,-15.5 0,-6 0,4 -19,-5.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="19,-15.5 0,-6 0,4 19,-5.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<line x1="-14" y1="-6" x2="-4" y2="-1" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<line x1="-14" y1="6" x2="-4" y2="11" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<circle cx="9" cy="-4" r="1.9" fill="' + led + '"/>' +
            '<circle cx="14" cy="-6.5" r="1.3" fill="var(--success, #34d399)"/>' +
          '</g>'
        );

      case 'pod-cluster':
        led = accentOverride || 'var(--theme-accent, #3b82f6)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-6 21,4 0,14 -21,4" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="-21,4 0,14 0,19 -21,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="21,4 0,14 0,19 21,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="0,-24 13,-17.5 0,-11 -13,-17.5" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1"/>' +
            '<polygon points="-13,-17.5 0,-11 0,5 -13,-1.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="13,-17.5 0,-11 0,5 13,-1.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<circle cx="0" cy="-17.5" r="2.2" fill="' + led + '"/>' +
          '</g>'
        );

      case 'api-tower':
        led = accentOverride || 'var(--warning, #f59e0b)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-26 14,-19 0,-12 -14,-19" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1"/>' +
            '<polygon points="-14,-19 0,-12 0,14 -14,7" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="14,-19 0,-12 0,14 14,7" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<line x1="-10" y1="-10" x2="-3" y2="-6.5" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<line x1="-10" y1="-4" x2="-3" y2="-0.5" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<line x1="-10" y1="2" x2="-3" y2="5.5" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<circle cx="0" cy="-19" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'ci-runner':
        led = accentOverride || 'var(--theme-accent, #3b82f6)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-18 17,-9.5 0,-1 -17,-9.5" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="-17,-9.5 0,-1 0,15 -17,6.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="17,-9.5 0,-1 0,15 17,6.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<line x1="-11" y1="0" x2="-3" y2="4" stroke="' + subStroke + '" stroke-width="1.15"/>' +
            '<line x1="-11" y1="5" x2="-3" y2="9" stroke="' + subStroke + '" stroke-width="1.15"/>' +
            '<circle cx="7" cy="5" r="2" fill="' + led + '"/>' +
          '</g>'
        );

      case 'acl-slab':
      case 'acl-slab-cyan':
        led = accentOverride || (kind === 'acl-slab' ? 'var(--warning, #f59e0b)' : 'var(--theme-accent, #3b82f6)');
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="-14,-18 10,-6 16,-9 -8,-21" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1"/>' +
            '<polygon points="-14,-18 10,-6 10,16 -14,4" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="10,-6 16,-9 16,13 10,16" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<line x1="-9" y1="-9" x2="5" y2="-2" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<line x1="-9" y1="-3" x2="5" y2="4" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<circle cx="-2" cy="4" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'database':
        led = accentOverride || 'var(--warning, #f59e0b)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-22 18,-13 0,-4 -18,-13" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1"/>' +
            '<polygon points="-18,-13 0,-4 0,15 -18,6" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="18,-13 0,-4 0,15 18,6" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M -18,-6 L 0,3 L 18,-6" fill="none" stroke="' + subStroke + '" stroke-width="1.05"/>' +
            '<path d="M -18,0 L 0,9 L 18,0" fill="none" stroke="' + subStroke + '" stroke-width="1.05"/>' +
            '<circle cx="-11" cy="-3" r="1.6" fill="' + led + '"/>' +
            '<circle cx="-11" cy="3" r="1.6" fill="var(--theme-accent, #3b82f6)"/>' +
          '</g>'
        );

      case 'iam-prism':
        led = accentOverride || 'var(--danger, #f43f5e)';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-16 14,-9 0,-2 -14,-9" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1.1"/>' +
            '<polygon points="-14,-9 0,-2 0,10 -14,3" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="14,-9 0,-2 0,10 14,3" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="0,-28 7,-21 0,-15 -7,-21" fill="' + topFill + '" stroke="' + led + '" stroke-width="1.2"/>' +
            '<circle cx="0" cy="-21" r="2.2" fill="' + led + '"/>' +
          '</g>'
        );

      case 'kms-vault':
        led = accentOverride || 'var(--warning, #f59e0b)';
        return (
          '<g class="iso-icon-lift">' +
            '<path d="M -16,-10 L -16,9 A 16 8.5 0 0 0 16,9 L 16,-10 Z" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M 0,-1.5 L 0,17.5 A 16 8.5 0 0 0 16,9 L 16,-10 A 16 8.5 0 0 1 0,-1.5 Z" fill="' + rightFill + '" opacity="0.72"/>' +
            '<ellipse cx="0" cy="-10" rx="16" ry="8.5" fill="' + topHi + '" stroke="' + strokeHi + '" stroke-width="1"/>' +
            '<ellipse cx="0" cy="-10" rx="8.5" ry="4.4" fill="none" stroke="' + led + '" stroke-opacity="0.7" stroke-width="1.2"/>' +
            '<circle cx="0" cy="-10" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      default:
        return isoIconMarkup('ci-runner', accentOverride);
    }
  }

  /**
   * Append a 2.5D isometric pedestal + hardware icon into parent <g> at (cx, cy).
   */
  function drawIsoPedestalNode(parent, cx, cy, kind, opts) {
    opts = opts || {};
    var prefix = opts.prefix || 'iso';
    var isHit = !!opts.isHit;
    var scale = opts.scale || 1;
    var g = isoEl('g', {
      transform: 'translate(' + cx + ',' + cy + ')' + (scale !== 1 ? ' scale(' + scale + ')' : ''),
    }, parent);

    var pedHtml = isHit
      ? '<g class="hit-ring-pulse">' +
          '<ellipse cx="0" cy="7" rx="46" ry="21" fill="url(#' + prefix + '-hit-glow)"/>' +
          '<polygon points="0,-17 34,0 0,17 -34,0" fill="var(--iso-ped-fill)" stroke="var(--iso-ped-hit-stroke)" stroke-width="1.25" filter="url(#' + prefix + '-glow)"/>' +
          '<polygon points="0,-11 22,0 0,11 -22,0" fill="none" stroke="var(--iso-ped-hit-inner)" stroke-width="0.85"/>' +
        '</g>'
      : '<ellipse cx="0" cy="8" rx="30" ry="14" fill="url(#' + prefix + '-shadow)"/>' +
        '<polygon points="0,-13 26,0 0,13 -26,0" fill="var(--iso-ped-fill)" stroke="var(--iso-ped-stroke)" stroke-width="0.9"/>';

    g.innerHTML = pedHtml + '<g transform="translate(0,-6)">' + isoIconMarkup(kind, opts.accent) + '</g>';
    return g;
  }

  /**
   * Architectural zone box using theme CSS variables (--iso-zone-<theme>-*).
   */
  function drawZone(parent, x0, y0, x1, y1, opts) {
    opts = opts || {};
    var prefix = opts.prefix || 'iso';
    var theme = opts.theme || 'slate'; // blue | slate | amber | crimson | emerald
    var g = isoEl('g', { class: opts.className || 'iso-zone-box' }, parent);
    var w = Math.max(40, x1 - x0), h = Math.max(40, y1 - y0);
    var strokeVar = 'var(--iso-zone-' + theme + '-stroke)';
    var cornerVar = 'var(--iso-zone-' + theme + '-corner)';
    var textVar = 'var(--iso-zone-' + theme + '-text)';

    isoEl('rect', {
      x: x0, y: y0, width: w, height: h, rx: 10,
      fill: 'url(#' + prefix + '-zone-' + theme + ')',
      stroke: strokeVar,
      'stroke-width': '1.05',
      'stroke-dasharray': '5 4',
    }, g);

    // 4 architectural corner L-ticks
    var t = Math.min(14, w * 0.16, h * 0.16);
    [
      (x0 + t) + ',' + y0 + ' ' + x0 + ',' + y0 + ' ' + x0 + ',' + (y0 + t),
      (x1 - t) + ',' + y0 + ' ' + x1 + ',' + y0 + ' ' + x1 + ',' + (y0 + t),
      (x1 - t) + ',' + y1 + ' ' + x1 + ',' + y1 + ' ' + x1 + ',' + (y1 - t),
      (x0 + t) + ',' + y1 + ' ' + x0 + ',' + y1 + ' ' + x0 + ',' + (y1 - t),
    ].forEach(function (pts) {
      isoEl('polyline', {
        points: pts, fill: 'none', stroke: cornerVar, 'stroke-width': '1.5',
      }, g);
    });

    if (opts.label) {
      var labelText = opts.label + (opts.count ? ' · ' + opts.count : '');
      var estW = Math.max(84, Math.min(w - 24, labelText.length * 8.6 + 28));
      isoEl('rect', {
        x: x0 + 12, y: y0 + 8, width: estW, height: 21, rx: 5,
        fill: 'var(--iso-zone-pill-bg)', stroke: strokeVar, 'stroke-width': '0.9',
      }, g);
      isoEl('circle', { cx: x0 + 22, cy: y0 + 18.5, r: 2.7, fill: cornerVar }, g);
      var lbl = isoEl('text', {
        x: x0 + 30, y: y0 + 22,
        fill: textVar,
        'font-size': '11',
        'font-weight': '600',
        'letter-spacing': '0.25',
      }, g);
      lbl.textContent = labelText;
    }
    return g;
  }

  function iconForService(key, kind) {
    if (kind === 'docker') return 'kms-vault';
    switch ((key || '').toLowerCase()) {
      case 'mysql':
      case 'redis':
      case 'postgres':
        return 'database';
      case 'elasticsearch':
      case 'nginx-admin':
      case 'thinkphp':
        return 'api-tower';
      case 'ssh':
      case 'telnet':
      case 'ftp':
        return 'ci-runner';
      case 'smb':
      case 'modbus':
        return 'kms-vault';
      default:
        return 'pod-cluster';
    }
  }

  function iconForNode(n) {
    var z = (n.zone || '').toLowerCase();
    if (z.indexOf('dmz') >= 0) return 'gateway-cyan';
    if (z.indexOf('核心') >= 0) return 'database';
    if (z.indexOf('管理') >= 0) return 'acl-slab-cyan';
    if (z.indexOf('办公') >= 0) return 'ci-runner';
    if (z.indexOf('业务') >= 0) return 'pod-cluster';
    return 'api-tower';
  }

  global.IsoTopo = {
    el: isoEl,
    ensureDefs: ensureIsoDefs,
    iconMarkup: isoIconMarkup,
    drawPedestalNode: drawIsoPedestalNode,
    drawZone: drawZone,
    iconForService: iconForService,
    iconForNode: iconForNode,
  };
})(window);
