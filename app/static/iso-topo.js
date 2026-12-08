/* Shared 2.5D Obsidian SecOps isometric hardware SVG primitives.
 * Used by both /admin/nodes and /admin/internet-topology so the two
 * topology canvases speak the same 3D visual language.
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
   * Inject the shared Obsidian SecOps SVG <defs> (isometric diamond grid,
   * soft glow filter, mineral zone gradients, pedestal floor glow & shadow).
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
      stroke: 'rgba(255,255,255,0.052)',
      'stroke-width': '0.9',
    }, pat);

    // Restrained crisp soft glow (no muddy neon blur)
    var flt = isoEl('filter', {
      id: prefix + '-glow',
      x: '-30%', y: '-30%', width: '160%', height: '160%',
    }, defs);
    isoEl('feGaussianBlur', { stdDeviation: '1.8', result: 'blur' }, flt);
    var m = isoEl('feMerge', {}, flt);
    isoEl('feMergeNode', { in: 'blur' }, m);
    isoEl('feMergeNode', { in: 'SourceGraphic' }, m);

    function addZoneGrad(name, c1, o1, c2, o2) {
      var g = isoEl('linearGradient', {
        id: prefix + '-zone-' + name,
        x1: '0%', y1: '0%', x2: '100%', y2: '100%',
      }, defs);
      isoEl('stop', { offset: '0%', 'stop-color': c1, 'stop-opacity': o1 }, g);
      isoEl('stop', { offset: '100%', 'stop-color': c2, 'stop-opacity': o2 }, g);
    }
    addZoneGrad('cyan', '#6fa6bf', '0.105', '#58879e', '0.045');
    addZoneGrad('slate', '#ffffff', '0.058', '#d4d4d4', '0.024');
    addZoneGrad('amber', '#c9a568', '0.11', '#9e7d47', '0.045');
    addZoneGrad('crimson', '#c46b7d', '0.11', '#8f4656', '0.042');
    addZoneGrad('emerald', '#56b590', '0.10', '#3d866b', '0.04');

    var hitGlow = isoEl('radialGradient', {
      id: prefix + '-hit-glow', cx: '50%', cy: '50%', r: '50%',
    }, defs);
    isoEl('stop', { offset: '0%', 'stop-color': '#ffffff', 'stop-opacity': '0.14' }, hitGlow);
    isoEl('stop', { offset: '60%', 'stop-color': '#ffffff', 'stop-opacity': '0.04' }, hitGlow);
    isoEl('stop', { offset: '100%', 'stop-color': '#ffffff', 'stop-opacity': '0' }, hitGlow);

    var shadow = isoEl('radialGradient', {
      id: prefix + '-shadow', cx: '50%', cy: '50%', r: '50%',
    }, defs);
    isoEl('stop', { offset: '0%', 'stop-color': '#000000', 'stop-opacity': '0.58' }, shadow);
    isoEl('stop', { offset: '100%', 'stop-color': '#000000', 'stop-opacity': '0' }, shadow);

    return defs;
  }

  /**
   * Return SVG markup for a 2.5D Obsidian isometric hardware icon centered at (0, 0).
   * Supported kinds:
   *   gateway-red, gateway-cyan, k8s-worker, pod-cluster, api-tower,
   *   ci-runner, acl-slab, acl-slab-cyan, database, iam-prism, kms-vault, internet-hub
   */
  function isoIconMarkup(kind, accentOverride) {
    var topFill = '#2c2c2c';
    var leftFill = '#1e1e1e';
    var rightFill = '#151515';
    var stroke = 'rgba(255,255,255,0.36)';
    var subStroke = 'rgba(255,255,255,0.17)';
    var led;

    switch (kind) {
      case 'gateway-red':
      case 'gateway-cyan':
        led = accentOverride || (kind === 'gateway-red' ? '#dc7894' : '#8bc3dc');
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-16 24,-4 0,8 -24,-4" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="-24,-4 0,8 0,18 -24,6" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="24,-4 0,8 0,18 24,6" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M -7,-4 L 7,-4 M 0,-8 L 0,0" stroke="' + led + '" stroke-width="1.6" stroke-linecap="round"/>' +
            '<circle cx="-13" cy="5" r="1.5" fill="' + led + '"/>' +
            '<circle cx="-8" cy="7.5" r="1.2" fill="rgba(255,255,255,0.28)"/>' +
          '</g>'
        );

      case 'internet-hub':
        led = accentOverride || '#8bc3dc';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-10 26,3 0,16 -26,3" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="-26,3 0,16 0,22 -26,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="26,3 0,16 0,22 26,9" fill="#111111" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<circle cx="0" cy="-12" r="15" fill="#1c2228" stroke="rgba(139,195,220,0.68)" stroke-width="1.15"/>' +
            '<ellipse cx="0" cy="-12" rx="15" ry="5.5" fill="none" stroke="rgba(139,195,220,0.42)" stroke-width="0.9"/>' +
            '<ellipse cx="0" cy="-12" rx="6.5" ry="15" fill="none" stroke="rgba(139,195,220,0.42)" stroke-width="0.9"/>' +
            '<line x1="-13" y1="-18" x2="13" y2="-18" stroke="rgba(139,195,220,0.26)" stroke-width="0.8"/>' +
            '<line x1="-13" y1="-6" x2="13" y2="-6" stroke="rgba(139,195,220,0.26)" stroke-width="0.8"/>' +
            '<circle cx="5" cy="-15" r="2" fill="' + led + '"/>' +
          '</g>'
        );

      case 'k8s-worker':
        led = accentOverride || '#8bc3dc';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-10 22,1 0,12 -22,1" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="-22,1 0,12 0,22 -22,11" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="22,1 0,12 0,22 22,11" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="0,-25 19,-15.5 0,-6 -19,-15.5" fill="#323232" stroke="rgba(255,255,255,0.46)" stroke-width="1"/>' +
            '<polygon points="-19,-15.5 0,-6 0,4 -19,-5.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="19,-15.5 0,-6 0,4 19,-5.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<line x1="-14" y1="-6" x2="-4" y2="-1" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<line x1="-14" y1="6" x2="-4" y2="11" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<circle cx="9" cy="-4" r="1.8" fill="' + led + '"/>' +
            '<circle cx="14" cy="-6.5" r="1.2" fill="rgba(255,255,255,0.4)"/>' +
          '</g>'
        );

      case 'pod-cluster':
        led = accentOverride || '#8bc3dc';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-6 21,4 0,14 -21,4" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="-21,4 0,14 0,19 -21,9" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="21,4 0,14 0,19 21,9" fill="#121212" stroke="' + stroke + '" stroke-width="0.9"/>' +
            '<polygon points="0,-24 13,-17.5 0,-11 -13,-17.5" fill="#323232" stroke="rgba(255,255,255,0.48)" stroke-width="1"/>' +
            '<polygon points="-13,-17.5 0,-11 0,5 -13,-1.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="13,-17.5 0,-11 0,5 13,-1.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<circle cx="0" cy="-17.5" r="2.2" fill="' + led + '"/>' +
          '</g>'
        );

      case 'api-tower':
        led = accentOverride || '#d6ba78';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-26 14,-19 0,-12 -14,-19" fill="#303030" stroke="rgba(255,255,255,0.42)" stroke-width="1"/>' +
            '<polygon points="-14,-19 0,-12 0,14 -14,7" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<polygon points="14,-19 0,-12 0,14 14,7" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="0.95"/>' +
            '<line x1="-10" y1="-10" x2="-3" y2="-6.5" stroke="' + subStroke + '" stroke-width="1"/>' +
            '<line x1="-10" y1="-4" x2="-3" y2="-0.5" stroke="' + subStroke + '" stroke-width="1"/>' +
            '<line x1="-10" y1="2" x2="-3" y2="5.5" stroke="' + subStroke + '" stroke-width="1"/>' +
            '<circle cx="0" cy="-19" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'ci-runner':
        led = accentOverride || '#8bc3dc';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-18 17,-9.5 0,-1 -17,-9.5" fill="' + topFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="-17,-9.5 0,-1 0,15 -17,6.5" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="17,-9.5 0,-1 0,15 17,6.5" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<line x1="-11" y1="0" x2="-3" y2="4" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<line x1="-11" y1="5" x2="-3" y2="9" stroke="' + subStroke + '" stroke-width="1.1"/>' +
            '<circle cx="7" cy="5" r="1.9" fill="' + led + '"/>' +
          '</g>'
        );

      case 'acl-slab':
      case 'acl-slab-cyan':
        led = accentOverride || (kind === 'acl-slab' ? '#d6ba78' : '#8bc3dc');
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="-14,-18 10,-6 16,-9 -8,-21" fill="#323232" stroke="rgba(255,255,255,0.44)" stroke-width="1"/>' +
            '<polygon points="-14,-18 10,-6 10,16 -14,4" fill="' + leftFill + '" stroke="rgba(255,255,255,0.38)" stroke-width="1"/>' +
            '<polygon points="10,-6 16,-9 16,13 10,16" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<line x1="-9" y1="-9" x2="5" y2="-2" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<line x1="-9" y1="-3" x2="5" y2="4" stroke="' + subStroke + '" stroke-width="1.2"/>' +
            '<circle cx="-2" cy="4" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'database':
        led = accentOverride || '#d6ba78';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-22 18,-13 0,-4 -18,-13" fill="#2e2e2e" stroke="rgba(255,255,255,0.42)" stroke-width="1"/>' +
            '<polygon points="-18,-13 0,-4 0,15 -18,6" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="18,-13 0,-4 0,15 18,6" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M -18,-6 L 0,3 L 18,-6" fill="none" stroke="' + subStroke + '" stroke-width="1"/>' +
            '<path d="M -18,0 L 0,9 L 18,0" fill="none" stroke="' + subStroke + '" stroke-width="1"/>' +
            '<circle cx="-11" cy="-3" r="1.5" fill="' + led + '"/>' +
            '<circle cx="-11" cy="3" r="1.5" fill="#dc7894"/>' +
          '</g>'
        );

      case 'iam-prism':
        led = accentOverride || '#dc7894';
        return (
          '<g class="iso-icon-lift">' +
            '<polygon points="0,-16 14,-9 0,-2 -14,-9" fill="#323232" stroke="rgba(255,255,255,0.52)" stroke-width="1.1"/>' +
            '<polygon points="-14,-9 0,-2 0,10 -14,3" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="14,-9 0,-2 0,10 14,3" fill="' + rightFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<polygon points="0,-28 7,-21 0,-15 -7,-21" fill="#242424" stroke="rgba(255,255,255,0.68)" stroke-width="1.1"/>' +
            '<circle cx="0" cy="-21" r="2.1" fill="' + led + '"/>' +
          '</g>'
        );

      case 'kms-vault':
        led = accentOverride || '#dc7894';
        return (
          '<g class="iso-icon-lift">' +
            '<path d="M -16,-10 L -16,9 A 16 8.5 0 0 0 16,9 L 16,-10 Z" fill="' + leftFill + '" stroke="' + stroke + '" stroke-width="1"/>' +
            '<path d="M 0,-1.5 L 0,17.5 A 16 8.5 0 0 0 16,9 L 16,-10 A 16 8.5 0 0 1 0,-1.5 Z" fill="' + rightFill + '" opacity="0.72"/>' +
            '<ellipse cx="0" cy="-10" rx="16" ry="8.5" fill="#303030" stroke="rgba(255,255,255,0.44)" stroke-width="1"/>' +
            '<ellipse cx="0" cy="-10" rx="8.5" ry="4.4" fill="none" stroke="rgba(220,120,148,0.62)" stroke-width="1.2"/>' +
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
    var g = isoEl('g', { transform: 'translate(' + cx + ',' + cy + ')' + (scale !== 1 ? ' scale(' + scale + ')' : '') }, parent);

    var pedHtml = isHit
      ? '<g class="hit-ring-pulse">' +
          '<ellipse cx="0" cy="7" rx="48" ry="23" fill="url(#' + prefix + '-hit-glow)"/>' +
          '<polygon points="0,-18 36,0 0,18 -36,0" fill="rgba(255,255,255,0.035)" stroke="rgba(255,255,255,0.72)" stroke-width="1.2" filter="url(#' + prefix + '-glow)"/>' +
          '<polygon points="0,-12 24,0 0,12 -24,0" fill="none" stroke="rgba(255,255,255,0.22)" stroke-width="0.8"/>' +
        '</g>'
      : '<ellipse cx="0" cy="8" rx="32" ry="15" fill="url(#' + prefix + '-shadow)"/>' +
        '<polygon points="0,-14 28,0 0,14 -28,0" fill="rgba(255,255,255,0.018)" stroke="rgba(255,255,255,0.12)" stroke-width="0.85"/>';

    g.innerHTML = pedHtml + '<g transform="translate(0,-6)">' + isoIconMarkup(kind, opts.accent) + '</g>';
    return g;
  }

  /**
   * Draw an Obsidian architectural zone box (mineral matte fill, dashed border,
   * corner L-ticks, dark floor-caption pill).
   */
  function drawObsidianZone(parent, x0, y0, x1, y1, opts) {
    opts = opts || {};
    var prefix = opts.prefix || 'iso';
    var theme = opts.theme || 'slate'; // cyan | slate | amber | crimson | emerald
    var PAL = {
      cyan:    { stroke: 'rgba(139,195,220,0.28)', corner: 'rgba(139,195,220,0.58)', text: 'rgba(182,206,218,0.76)' },
      slate:   { stroke: 'rgba(255,255,255,0.16)', corner: 'rgba(255,255,255,0.40)', text: 'rgba(205,205,205,0.72)' },
      amber:   { stroke: 'rgba(214,182,120,0.28)', corner: 'rgba(214,182,120,0.56)', text: 'rgba(214,198,166,0.76)' },
      crimson: { stroke: 'rgba(212,120,144,0.28)', corner: 'rgba(212,120,144,0.56)', text: 'rgba(220,174,186,0.78)' },
      emerald: { stroke: 'rgba(110,204,166,0.26)', corner: 'rgba(110,204,166,0.54)', text: 'rgba(170,220,198,0.76)' },
    };
    var pal = PAL[theme] || PAL.slate;
    var g = isoEl('g', { class: opts.className || 'iso-zone-box' }, parent);
    var w = Math.max(40, x1 - x0), h = Math.max(40, y1 - y0);

    isoEl('rect', {
      x: x0, y: y0, width: w, height: h, rx: 10,
      fill: 'url(#' + prefix + '-zone-' + theme + ')',
      stroke: pal.stroke,
      'stroke-width': '1',
      'stroke-dasharray': '4 4',
    }, g);

    // 4 architectural corner L-ticks
    var t = Math.min(14, w * 0.16, h * 0.16);
    var corners = [
      (x0 + t) + ',' + y0 + ' ' + x0 + ',' + y0 + ' ' + x0 + ',' + (y0 + t),
      (x1 - t) + ',' + y0 + ' ' + x1 + ',' + y0 + ' ' + x1 + ',' + (y0 + t),
      (x1 - t) + ',' + y1 + ' ' + x1 + ',' + y1 + ' ' + x1 + ',' + (y1 - t),
      (x0 + t) + ',' + y1 + ' ' + x0 + ',' + y1 + ' ' + x0 + ',' + (y1 - t),
    ];
    corners.forEach(function (pts) {
      isoEl('polyline', {
        points: pts, fill: 'none', stroke: pal.corner, 'stroke-width': '1.45',
      }, g);
    });

    if (opts.label) {
      var labelText = opts.label + (opts.count ? ' · ' + opts.count : '');
      var estW = Math.max(88, Math.min(w - 24, labelText.length * 8.4 + 28));
      isoEl('rect', {
        x: x0 + 12, y: y0 + 8, width: estW, height: 21, rx: 4,
        fill: 'rgba(14,14,14,0.82)', stroke: pal.stroke, 'stroke-width': '0.9',
      }, g);
      isoEl('circle', { cx: x0 + 22, cy: y0 + 18.5, r: 2.6, fill: pal.corner }, g);
      var lbl = isoEl('text', {
        x: x0 + 30, y: y0 + 22,
        fill: pal.text,
        'font-size': '11',
        'font-weight': '500',
        'letter-spacing': '0.3',
      }, g);
      lbl.textContent = labelText;
    }
    return g;
  }

  /**
   * Pick a 2.5D hardware icon kind for a honeypot service key.
   */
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

  /**
   * Pick a 2.5D hardware icon kind for a managed/remote node by zone/type.
   */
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
    drawZone: drawObsidianZone,
    iconForService: iconForService,
    iconForNode: iconForNode,
  };
})(window);
