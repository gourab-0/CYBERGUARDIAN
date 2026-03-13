import React, { useEffect, useRef, useCallback, useMemo, useState } from 'react';

const DEFAULT_BEHIND_GRADIENT =
  'radial-gradient(farthest-side circle at var(--pointer-x) var(--pointer-y),hsla(266,100%,90%,var(--card-opacity)) 4%,hsla(266,50%,80%,calc(var(--card-opacity)*0.75)) 10%,hsla(266,25%,70%,calc(var(--card-opacity)*0.5)) 50%,hsla(266,0%,60%,0) 100%),radial-gradient(35% 52% at 55% 20%,#00ffaac4 0%,#073aff00 100%),radial-gradient(100% 100% at 50% 50%,#00c1ffff 1%,#073aff00 76%),conic-gradient(from 124deg at 50% 50%,#c137ffff 0%,#07c6ffff 40%,#07c6ffff 60%,#c137ffff 100%)';

const DEFAULT_INNER_GRADIENT = 'linear-gradient(145deg,#60496e30 0%,#71C4FF20 100%)';

const DEVELOPER_ICON_URLS = {
  shieldIcon: 'https://cdn.jsdelivr.net/npm/simple-icons@v9/icons/shield.svg',
};

const GRAIN_TEXTURE_URLS = {
  tech: 'data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjAwIiBoZWlnaHQ9IjIwMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KICA8ZGVmcz4KICAgIDxwYXR0ZXJuIGlkPSJncmlkIiB3aWR0aD0iMjAiIGhlaWdodD0iMjAiIHBhdHRlcm5Vbml0cz0idXNlclNwYWNlT25Vc2UiPgogICAgICA8cGF0aCBkPSJNIDIwIDAgTCAwIDAgMCAyMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJyZ2JhKDI1NSwyNTUsMjU1LDAuMSkiIHN0cm9rZS13aWR0aD0iMSIvPgogICAgPC9wYXR0ZXJuPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iMTAwJSIgaGVpZ2h0PSIxMDAlIiBmaWxsPSJ1cmwoI2dyaWQpIi8+Cjwvc3ZnPgo='
};

const ANIMATION_CONFIG = {
  SMOOTH_DURATION: 600,
  INITIAL_DURATION: 1500,
  INITIAL_X_OFFSET: 70,
  INITIAL_Y_OFFSET: 60,
};

const clamp = (value, min = 0, max = 100) => Math.min(Math.max(value, min), max);
const round = (value, precision = 3) => parseFloat(value.toFixed(precision));
const adjust = (value, fromMin, fromMax, toMin, toMax) =>
  round(toMin + ((toMax - toMin) * (value - fromMin)) / (fromMax - fromMin));
const easeInOutCubic = x => (x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2);

const ProfileCard = ({
  avatarUrl = 'about-gourab.jpg',
  iconUrl = DEVELOPER_ICON_URLS.shieldIcon,
  grainUrl = GRAIN_TEXTURE_URLS.tech,
  behindGradient,
  innerGradient,
  showBehindGradient = true,
  className = '',
  enableTilt = true,
  name = 'GOURAB .G. GHOSH',
  title = 'Cybersecurity Engineer',
  handle = 'ggg',
  status = 'Online',
  bio = 'Cybersecurity engineer and webdeveloper specializing in threat detection, vulnerability assessment, and secure web application development.',
  skills = ['Cybersecurity', 'Web Developer', 'Penetration Testing', 'Network Security'],
  location = 'Mumbai, Maharashtra, India',
  experience = 'some years',
  email = 'gourabghosh828@email.com'
}) => {
  const wrapRef = useRef(null);
  const cardRef = useRef(null);
  const [isFlipped, setIsFlipped] = useState(false);

  const animationHandlers = useMemo(() => {
    if (!enableTilt) return null;

    let rafId = null;

    const updateCardTransform = (offsetX, offsetY, card, wrap) => {
      if (isFlipped) return;

      const width = card.clientWidth;
      const height = card.clientHeight;
      const percentX = clamp((100 / width) * offsetX);
      const percentY = clamp((100 / height) * offsetY);
      const centerX = percentX - 50;
      const centerY = percentY - 50;

      const properties = {
        '--pointer-x': `${percentX}%`,
        '--pointer-y': `${percentY}%`,
        '--background-x': `${adjust(percentX, 0, 100, 35, 65)}%`,
        '--background-y': `${adjust(percentY, 0, 100, 35, 65)}%`,
        '--pointer-from-center': `${clamp(Math.hypot(percentY - 50, percentX - 50) / 50, 0, 1)}`,
        '--pointer-from-top': `${percentY / 100}`,
        '--pointer-from-left': `${percentX / 100}`,
        '--rotate-x': `${round(-(centerX / 5))}deg`,
        '--rotate-y': `${round(centerY / 4)}deg`
      };

      Object.entries(properties).forEach(([property, value]) => {
        wrap.style.setProperty(property, value);
      });
    };

    const createSmoothAnimation = (duration, startX, startY, card, wrap) => {
      const startTime = performance.now();
      const targetX = wrap.clientWidth / 2;
      const targetY = wrap.clientHeight / 2;

      const animationLoop = currentTime => {
        const elapsed = currentTime - startTime;
        const progress = clamp(elapsed / duration);
        const easedProgress = easeInOutCubic(progress);
        const currentX = adjust(easedProgress, 0, 1, startX, targetX);
        const currentY = adjust(easedProgress, 0, 1, startY, targetY);

        updateCardTransform(currentX, currentY, card, wrap);

        if (progress < 1) {
          rafId = requestAnimationFrame(animationLoop);
        }
      };

      rafId = requestAnimationFrame(animationLoop);
    };

    return {
      updateCardTransform,
      createSmoothAnimation,
      cancelAnimation: () => {
        if (rafId) {
          cancelAnimationFrame(rafId);
          rafId = null;
        }
      }
    };
  }, [enableTilt, isFlipped]);

  const handlePointerMove = useCallback(
    event => {
      const card = cardRef.current;
      const wrap = wrapRef.current;
      if (!card || !wrap || !animationHandlers || isFlipped) return;
      const rect = card.getBoundingClientRect();
      animationHandlers.updateCardTransform(event.clientX - rect.left, event.clientY - rect.top, card, wrap);
    },
    [animationHandlers, isFlipped]
  );

  const handlePointerEnter = useCallback(() => {
    const card = cardRef.current;
    const wrap = wrapRef.current;
    if (!card || !wrap || !animationHandlers || isFlipped) return;
    animationHandlers.cancelAnimation();
    wrap.classList.add('active');
    card.classList.add('active');
  }, [animationHandlers, isFlipped]);

  const handlePointerLeave = useCallback(
    event => {
      const card = cardRef.current;
      const wrap = wrapRef.current;
      if (!card || !wrap || !animationHandlers || isFlipped) return;
      animationHandlers.createSmoothAnimation(ANIMATION_CONFIG.SMOOTH_DURATION, event.offsetX, event.offsetY, card, wrap);
      wrap.classList.remove('active');
      card.classList.remove('active');
    },
    [animationHandlers, isFlipped]
  );

  const handleCardClick = useCallback(() => {
    setIsFlipped(prev => !prev);
  }, []);

  useEffect(() => {
    if (!enableTilt || !animationHandlers) return;
    const card = cardRef.current;
    const wrap = wrapRef.current;
    if (!card || !wrap) return;

    const pointerMoveHandler = handlePointerMove;
    const pointerEnterHandler = handlePointerEnter;
    const pointerLeaveHandler = handlePointerLeave;

    if (!isFlipped) {
      card.addEventListener('pointerenter', pointerEnterHandler);
      card.addEventListener('pointermove', pointerMoveHandler);
      card.addEventListener('pointerleave', pointerLeaveHandler);

      const initialX = wrap.clientWidth - ANIMATION_CONFIG.INITIAL_X_OFFSET;
      const initialY = ANIMATION_CONFIG.INITIAL_Y_OFFSET;
      animationHandlers.updateCardTransform(initialX, initialY, card, wrap);
      animationHandlers.createSmoothAnimation(ANIMATION_CONFIG.INITIAL_DURATION, initialX, initialY, card, wrap);
    }

    return () => {
      card.removeEventListener('pointerenter', pointerEnterHandler);
      card.removeEventListener('pointermove', pointerMoveHandler);
      card.removeEventListener('pointerleave', pointerLeaveHandler);
      animationHandlers.cancelAnimation();
    };
  }, [enableTilt, animationHandlers, handlePointerMove, handlePointerEnter, handlePointerLeave, isFlipped]);

  const cardStyle = useMemo(
    () => ({
      '--icon': iconUrl ? `url(${iconUrl})` : 'none',
      '--grain': grainUrl ? `url(${grainUrl})` : 'none',
      '--behind-gradient': showBehindGradient ? (behindGradient ?? DEFAULT_BEHIND_GRADIENT) : 'none',
      '--inner-gradient': innerGradient ?? DEFAULT_INNER_GRADIENT
    }),
    [iconUrl, grainUrl, showBehindGradient, behindGradient, innerGradient]
  );

  const styles = `
    * { box-sizing: border-box; }
    body { margin: 0; padding: 0; overflow: hidden; }
    
    :root {
      --pointer-x: 50%; --pointer-y: 50%; --pointer-from-center: 0; --pointer-from-top: 0.5; --pointer-from-left: 0.5; --card-opacity: 0; --rotate-x: 0deg; --rotate-y: 0deg; --background-x: 50%; --background-y: 50%; --card-radius: 30px;
    }
    
    .pc-container {
      height: 100vh;
      width: 100%;
      background-color: #000000;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      overflow: hidden;
    }
    
    .pc-card-wrapper { 
      perspective: 500px; 
      transform: translate3d(0, 0, 0.1px); 
      position: relative; 
      touch-action: none; 
    }
    
    .pc-card-wrapper::before { 
      content: ''; 
      position: absolute; 
      inset: -10px; 
      background: inherit; 
      background-position: inherit; 
      border-radius: inherit; 
      transition: all 0.5s ease; 
      filter: contrast(2) saturate(2) blur(36px); 
      transform: scale(0.8) translate3d(0, 0, 0.1px); 
      background-size: 100% 100%; 
      background-image: var(--behind-gradient); 
    }
    
    .pc-card-wrapper:hover, .pc-card-wrapper.active { --card-opacity: 1; }
    .pc-card-wrapper:hover::before, .pc-card-wrapper.active::before { 
      filter: contrast(1) saturate(2) blur(40px) opacity(1); 
      transform: scale(0.9) translate3d(0, 0, 0.1px); 
    }
    
    .pc-card { 
      height: 75svh; 
      max-height: 550px; 
      aspect-ratio: 0.718; 
      border-radius: var(--card-radius); 
      position: relative; 
      transition: transform 0.8s cubic-bezier(0.4, 0.0, 0.2, 1); 
      transform-style: preserve-3d; 
      cursor: pointer; 
    }
    
    .pc-card.flipped { transform: rotateY(180deg); }
    .pc-card:not(.flipped):hover, .pc-card:not(.flipped).active { 
      transition: none; 
      transform: rotateX(var(--rotate-y)) rotateY(var(--rotate-x)); 
    }
    
    .pc-card-face { 
      position: absolute; 
      inset: 0; 
      backface-visibility: hidden; 
      border-radius: var(--card-radius); 
      overflow: hidden; 
    }
    
    .pc-card-front { 
      background-blend-mode: color-dodge, normal, normal, normal;
      box-shadow: rgba(0, 0, 0, 0.8) calc((var(--pointer-from-left) * 10px) - 3px) calc((var(--pointer-from-top) * 20px) - 6px) 20px -5px;
      background-size: 100% 100%;
      background-position: 0 0, 0 0, 50% 50%, 0 0;
      background-image: radial-gradient(farthest-side circle at var(--pointer-x) var(--pointer-y), hsla(266, 100%, 90%, var(--card-opacity)) 4%, hsla(266, 50%, 80%, calc(var(--card-opacity) * 0.75)) 10%, hsla(266, 25%, 70%, calc(var(--card-opacity) * 0.5)) 50%, hsla(266, 0%, 60%, 0) 100%), radial-gradient(35% 52% at 55% 20%, #00ffaac4 0%, #073aff00 100%), radial-gradient(100% 100% at 50% 50%, #00c1ffff 1%, #073aff00 76%), conic-gradient(from 124deg at 50% 50%, #c137ffff 0%, #07c6ffff 40%, #07c6ffff 60%, #c137ffff 100%);
    }
    
    .pc-card-back { 
      transform: rotateY(180deg); 
      background: linear-gradient(145deg, rgba(96, 73, 110, 0.95) 0%, rgba(113, 196, 255, 0.3) 100%); 
      backdrop-filter: blur(20px); 
      border: 1px solid rgba(255, 255, 255, 0.1); 
    }
    
    .pc-inside { 
      position: absolute; 
      inset: 1px; 
      border-radius: var(--card-radius); 
      background-image: var(--inner-gradient); 
      background-color: rgba(0, 0, 0, 0.3);
      overflow: hidden; 
    }
    
    .pc-avatar-image { 
      width: 100%; 
      height: 100%; 
      object-fit: cover; 
      position: absolute; 
      inset: 0;
      opacity: 1;
      filter: contrast(1.2) brightness(1.1) saturate(1.2) sharpen(1);
      z-index: 2;
    }
    
    .pc-shine { 
      position: absolute;
      inset: 0;
      mask-image: var(--icon); 
      mask-mode: luminance; 
      mask-repeat: repeat; 
      mask-size: 150%; 
      mask-position: top calc(200% - (var(--background-y) * 5)) left calc(100% - var(--background-x)); 
      transition: filter 0.6s ease; 
      filter: brightness(0.9) contrast(1.1) saturate(0.3) opacity(0.15);
      mix-blend-mode: color-dodge; 
      z-index: 3;
      pointer-events: none;
      background: transparent;
      background-size: 500% 500%, 300% 300%, 200% 200%;
      background-position: 0 var(--background-y), var(--background-x) var(--background-y), center;
      background-blend-mode: color, hard-light;
      background-image: repeating-linear-gradient(0deg, hsl(2, 100%, 73%) calc(5% * 1), hsl(53, 100%, 69%) calc(5% * 2), hsl(93, 100%, 69%) calc(5% * 3), hsl(176, 100%, 76%) calc(5% * 4), hsl(228, 100%, 74%) calc(5% * 5), hsl(283, 100%, 73%) calc(5% * 6), hsl(2, 100%, 73%) calc(5% * 7)), repeating-linear-gradient(-45deg, #0e152e 0%, hsl(180, 10%, 60%) 3.8%, hsl(180, 29%, 66%) 4.5%, hsl(180, 10%, 60%) 5.2%, #0e152e 10%, #0e152e 12%), radial-gradient(farthest-corner circle at var(--pointer-x) var(--pointer-y), hsla(0, 0%, 0%, 0.1) 12%, hsla(0, 0%, 0%, 0.15) 20%, hsla(0, 0%, 0%, 0.25) 120%);
    }
    
    .pc-card:hover .pc-shine, .pc-card.active .pc-shine { 
      filter: brightness(1.0) contrast(1.2) saturate(0.4) opacity(0.1); 
    }
    
    .pc-glare { 
      position: absolute;
      inset: 0;
      background-image: radial-gradient(farthest-corner circle at var(--pointer-x) var(--pointer-y), hsl(248, 25%, 80%) 12%, hsla(207, 40%, 30%, 0.8) 90%); 
      mix-blend-mode: overlay; 
      filter: brightness(1.0) contrast(1.0) opacity(0.4);
      z-index: 4; 
      pointer-events: none;
    }
    
    .pc-text-overlay { 
      position: absolute; 
      bottom: 30px; 
      left: 0; 
      right: 0; 
      z-index: 5; 
      text-align: center; 
      pointer-events: none;
    }
    
    .pc-name { 
      font-weight: 600; 
      margin: 0 0 8px 0; 
      font-size: min(5svh, 3em); 
      background-image: linear-gradient(to bottom, #fff, #6f6fbe); 
      background-size: 1em 1.5em; 
      -webkit-text-fill-color: transparent; 
      background-clip: text; 
      -webkit-background-clip: text; 
    }
    
    .pc-title { 
      font-weight: 600; 
      white-space: nowrap; 
      font-size: 16px; 
      margin: 0 auto; 
      width: min-content; 
      background-image: linear-gradient(to bottom, #fff, #4a4ac0); 
      background-size: 1em 1.5em; 
      -webkit-text-fill-color: transparent; 
      background-clip: text; 
      -webkit-background-clip: text; 
    }
    
    .pc-back-content { 
      padding: 35px 25px 25px 25px; 
      display: flex; 
      flex-direction: column; 
      justify-content: flex-start; 
      align-items: center; 
      height: 100%; 
      color: white; 
      text-align: center; 
      pointer-events: auto; 
      overflow: hidden; 
      box-sizing: border-box; 
    }
    
    .pc-back-header { margin-bottom: 15px; }
    .pc-back-name { 
      font-size: 2.2em; 
      font-weight: 700; 
      margin: 0 0 8px 0; 
      background: linear-gradient(135deg, #fff, #a78bfa, #60a5fa); 
      -webkit-background-clip: text; 
      -webkit-text-fill-color: transparent; 
      background-clip: text; 
    }
    
    .pc-back-title { 
      font-size: 1.1em; 
      color: rgba(255, 255, 255, 0.8); 
      margin: 0; 
    }
    
    .pc-back-bio { 
      font-size: 0.85em; 
      line-height: 1.4; 
      color: rgba(255, 255, 255, 0.9); 
      margin: 12px 0; 
      max-width: 90%; 
    }
    
    .pc-back-section { margin: 10px 0; width: 100%; }
    .pc-back-section-title { 
      font-size: 0.95em; 
      font-weight: 600; 
      color: #a78bfa; 
      margin-bottom: 8px; 
      text-align: left; 
    }
    
    .pc-skills-list { 
      display: flex; 
      flex-wrap: wrap; 
      gap: 6px; 
      justify-content: flex-start; 
    }
    
    .pc-skill-tag { 
      background: rgba(167, 139, 250, 0.2); 
      border: 1px solid rgba(167, 139, 250, 0.3); 
      padding: 4px 10px; 
      border-radius: 20px; 
      font-size: 0.8em; 
      color: rgba(255, 255, 255, 0.9); 
    }
    
    .pc-info-grid { 
      display: grid; 
      grid-template-columns: 1fr 1fr; 
      gap: 12px; 
      width: 100%; 
    }
    
    .pc-info-item { text-align: left; }
    .pc-info-label { 
      font-size: 0.8em; 
      color: #a78bfa; 
      margin-bottom: 2px; 
    }
    
    .pc-info-value { 
      font-size: 0.9em; 
      color: rgba(255, 255, 255, 0.9); 
      font-weight: 500; 
    }
    
    .pc-flip-hint { 
      position: absolute; 
      bottom: 15px; 
      left: 50%; 
      transform: translateX(-50%); 
      font-size: 0.75em; 
      color: rgba(255, 255, 255, 0.5); 
      text-align: center; 
    }
    
    @media (max-width: 768px) { 
      .pc-card { height: 70svh; max-height: 450px; } 
      .pc-name { font-size: min(4svh, 2.5em); } 
      .pc-title { font-size: 14px; } 
      .pc-back-content { padding: 20px; } 
      .pc-back-name { font-size: 1.8em; } 
    }
    
    @media (max-width: 480px) { 
      .pc-card { height: 60svh; max-height: 380px; } 
      .pc-name { font-size: min(3.5svh, 2em); } 
      .pc-title { font-size: 12px; } 
      .pc-back-content { padding: 15px; } 
      .pc-back-name { font-size: 1.6em; } 
      .pc-info-grid { grid-template-columns: 1fr; gap: 10px; } 
    }
  `;

  return (
    <>
      <style>{styles}</style>
      <div className="pc-container">
        <div ref={wrapRef} className={`pc-card-wrapper ${className}`.trim()} style={cardStyle}>
          <section ref={cardRef} className={`pc-card ${isFlipped ? 'flipped' : ''}`} onClick={handleCardClick}>
            <div className="pc-card-face pc-card-front">
              <div className="pc-inside">
                <img className="pc-avatar-image" src={avatarUrl} alt={`${name} avatar`} loading="lazy" />
                <div className="pc-shine" />
                <div className="pc-glare" />
                <div className="pc-text-overlay">
                  <h3 className="pc-name">{name}</h3>
                  <p className="pc-title">{title}</p>
                </div>
              </div>
            </div>
            
            <div className="pc-card-face pc-card-back">
              <div className="pc-back-content">
                <div className="pc-back-header">
                  <h2 className="pc-back-name">{name}</h2>
                  <p className="pc-back-title">{title}</p>
                </div>
                <p className="pc-back-bio">{bio}</p>
                <div className="pc-back-section">
                  <h4 className="pc-back-section-title">Skills</h4>
                  <div className="pc-skills-list">
                    {skills.map((skill, index) => (
                      <span key={index} className="pc-skill-tag">{skill}</span>
                    ))}
                  </div>
                </div>
                <div className="pc-info-grid">
                  <div className="pc-info-item">
                    <div className="pc-info-label">Location</div>
                    <div className="pc-info-value">{location}</div>
                  </div>
                  <div className="pc-info-item">
                    <div className="pc-info-label">Experience</div>
                    <div className="pc-info-value">{experience}</div>
                  </div>
                  <div className="pc-info-item">
                    <div className="pc-info-label">Email</div>
                    <div className="pc-info-value">{email}</div>
                  </div>
                  <div className="pc-info-item">
                    <div className="pc-info-label">Status</div>
                    <div className="pc-info-value">{status}</div>
                  </div>
                </div>
                <div className="pc-flip-hint">Click to flip back</div>
              </div>
            </div>
          </section>
        </div>
      </div>
    </>
  );
};

export function DashboardAbout() {
  return <ProfileCard />;
}
