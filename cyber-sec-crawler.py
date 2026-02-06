#!/usr/bin/env python3
"""
Elite Cybersecurity Job Crawler
================================
A production-grade job scraper that filters for genuine technical security roles
from verified company career pages and legitimate job portals.

Author: Claude
Version: 2.0
Date: February 2026
"""

import requests
from bs4 import BeautifulSoup
import re
import json
import time
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Set, Optional, Tuple
from urllib.parse import urljoin, urlparse, parse_qs
from dataclasses import dataclass, asdict
import concurrent.futures
from collections import defaultdict
import hashlib

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(f'job_crawler_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


@dataclass
class Job:
    """Represents a verified technical cybersecurity job posting"""
    title: str
    company: str
    location: str
    url: str
    description: str
    posted_date: Optional[str]
    source: str
    technical_score: float
    skills_mentioned: List[str]
    experience_level: str
    crawled_at: str
    unique_id: str

    def __post_init__(self):
        """Generate unique ID based on job content"""
        if not self.unique_id:
            content = f"{self.title}{self.company}{self.location}".lower()
            self.unique_id = hashlib.md5(content.encode()).hexdigest()


class DomainValidator:
    """
    Multi-layered domain validation to ensure only legitimate sources.
    Blocks spam sites, general job boards, and non-technical recruiters.
    """
    
    # BLACKLIST: Sites we explicitly reject (low quality, spam, irrelevant)
    BLACKLISTED_DOMAINS = {
        'linkedin.com', 'linkedin.in',
        'internshala.com',
        'naukri.com', 'naukrigulf.com',
        'monster.com', 'monsterindia.com',
        'shine.com',
        'timesjobs.com',
        'indeed.com', 'indeed.co.in',
        'glassdoor.com', 'glassdoor.co.in',
        'foundit.in',
        'freshersworld.com',
        'clickindia.com',
        'quikr.com',
        'hirist.com',
        'instahyre.com',
        'cutshort.io',
        'apna.co',
        'rozee.pk',
        'jobstreet.com',
        'careerjet.com',
        'jooble.org',
        'adzuna.com',
        'simplyhired.com',
        'ziprecruiter.com',
        'reed.co.uk',
        'totaljobs.com',
        'cv-library.co.uk',
        'dice.com'  # Often has too many recruiters
    }
    
    # WHITELIST: Verified legitimate job portals (technical focus)
    WHITELISTED_PORTALS = {
        'wellfound.com',  # Previously AngelList (startup jobs)
        'ycombinator.com',  # YC jobs
        'stackoverflow.com',  # Stack Overflow jobs
        'github.com',  # GitHub jobs
        'hackajob.com',  # Technical recruiter (curated)
        'triplebyte.com',  # Technical hiring
        'hired.com',  # Vetted technical jobs
        'whitetruffle.com',  # AI-matched tech jobs
        'cyberseek.org',  # Cybersecurity specific
        'cybersecurityjobs.com',  # Security focused
        'infosec-jobs.com',  # InfoSec specific
        'pentestjobs.com',  # Penetration testing jobs
        'bugcrowd.com',  # Bug bounty platform with jobs
        'hackerone.com',  # Bug bounty with career pages
        'secureworks.com',  # Security company
        'crowdstrike.com',  # Security company
        'paloaltonetworks.com',  # Security vendor
        'fortinet.com',  # Security vendor
        'checkpoint.com',  # Security vendor
        'cisecurity.org',  # CIS jobs
        'sans.org',  # SANS jobs
        'remotesecurityjobs.com',  # Remote security
    }
    
    # Top tech companies with strong security teams
    TOP_TECH_COMPANIES = {
        'google.com', 'meta.com', 'facebook.com', 'microsoft.com',
        'amazon.com', 'apple.com', 'netflix.com', 'adobe.com',
        'salesforce.com', 'oracle.com', 'cisco.com', 'vmware.com',
        'ibm.com', 'intel.com', 'amd.com', 'nvidia.com',
        'redhat.com', 'canonical.com', 'elastic.co',
        'databricks.com', 'snowflake.com', 'cloudflare.com',
        'fastly.com', 'okta.com', 'auth0.com', 'duo.com',
        'qualys.com', 'rapid7.com', 'tenable.com', 'splunk.com',
        'darktrace.com', 'sentinelone.com', 'varonis.com',
        'cyberark.com', 'proofpoint.com', 'zscaler.com',
        'mcafee.com', 'trendmicro.com', 'sophos.com',
        'fireeye.com', 'mandiant.com', 'carbon-black.com',
        'atlassian.com', 'slack.com', 'zoom.us', 'dropbox.com',
        'box.com', 'twilio.com', 'stripe.com', 'square.com',
        'paypal.com', 'shopify.com', 'uber.com', 'lyft.com',
        'airbnb.com', 'booking.com', 'expedia.com',
        'tesla.com', 'spacex.com', 'openai.com', 'anthropic.com',
    }
    
    # Financial sector (strong security needs)
    FINANCIAL_COMPANIES = {
        'jpmorgan.com', 'goldmansachs.com', 'morganstanley.com',
        'bankofamerica.com', 'wellsfargo.com', 'citi.com',
        'hsbc.com', 'barclays.com', 'deutschebank.com',
        'americanexpress.com', 'visa.com', 'mastercard.com',
        'blackrock.com', 'vanguard.com', 'fidelity.com',
        'schwab.com', 'interactivebrokers.com',
        'robinhood.com', 'coinbase.com', 'kraken.com',
        'gemini.com', 'binance.com'
    }
    
    # Consulting firms with cybersecurity practices
    CONSULTING_FIRMS = {
        'deloitte.com', 'pwc.com', 'ey.com', 'kpmg.com',
        'accenture.com', 'capgemini.com', 'cognizant.com',
        'boozallen.com', 'bah.com', 'mckinsey.com',
        'bcg.com', 'bain.com', 'slalom.com'
    }
    
    # Defense and government contractors
    DEFENSE_CONTRACTORS = {
        'lockheedmartin.com', 'northropgrumman.com', 'raytheon.com',
        'boeing.com', 'gd.com', 'l3harris.com', 'leidos.com',
        'saic.com', 'caci.com', 'mantech.com', 'parsons.com'
    }
    
    # Career page patterns for company websites
    CAREER_PAGE_PATTERNS = [
        r'/careers?/',
        r'/jobs?/',
        r'/opportunities/',
        r'/join-us/',
        r'/work-with-us/',
        r'/employment/',
        r'/recruiting/',
        r'/talent/',
        r'/openings/',
        r'careers?\.',
        r'jobs?\.',
    ]
    
    @classmethod
    def is_valid_domain(cls, url: str) -> Tuple[bool, str]:
        """
        Multi-stage domain validation.
        Returns (is_valid, reason)
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower().replace('www.', '')
            path = parsed.path.lower()
            
            # Stage 1: Blacklist check (immediate rejection)
            if any(blocked in domain for blocked in cls.BLACKLISTED_DOMAINS):
                return False, f"Blacklisted domain: {domain}"
            
            # Stage 2: Whitelist check (immediate approval)
            if any(approved in domain for approved in cls.WHITELISTED_PORTALS):
                return True, f"Whitelisted portal: {domain}"
            
            # Stage 3: Known good companies
            if any(company in domain for company in 
                   cls.TOP_TECH_COMPANIES | cls.FINANCIAL_COMPANIES | 
                   cls.CONSULTING_FIRMS | cls.DEFENSE_CONTRACTORS):
                # Must be on a career page
                if any(re.search(pattern, path) for pattern in cls.CAREER_PAGE_PATTERNS):
                    return True, f"Company career page: {domain}"
                return False, f"Not a career page: {domain}"
            
            # Stage 4: Generic career page detection
            # Allow if it's clearly a company career page
            if any(re.search(pattern, path) for pattern in cls.CAREER_PAGE_PATTERNS):
                # Additional check: not a job board subdomain
                if not any(keyword in domain for keyword in 
                          ['jobs.', 'careers.', 'apply.', 'recruiting.', 'talent.']):
                    # Could be a valid company site
                    return True, f"Potential company career page: {domain}"
            
            # Stage 5: Reject everything else
            return False, f"Unverified domain: {domain}"
            
        except Exception as e:
            logger.error(f"Domain validation error for {url}: {e}")
            return False, f"Validation error: {str(e)}"


class JobClassifier:
    """
    Advanced classifier to identify genuine technical security roles.
    Uses multiple scoring algorithms to filter out GRC, compliance, and non-technical positions.
    """
    
    # Primary technical roles we're targeting
    TARGET_ROLES = {
        'security engineer', 'security analyst', 'security researcher',
        'penetration tester', 'pentester', 'vapt', 'vulnerability analyst',
        'security intern', 'cybersecurity intern', 'infosec intern',
        'junior penetration tester', 'junior security engineer',
        'application security', 'appsec', 'product security',
        'cloud security engineer', 'infrastructure security',
        'detection engineer', 'threat hunter', 'soc analyst',
        'incident responder', 'incident response', 'dfir',
        'malware analyst', 'reverse engineer', 'exploit developer',
        'red team', 'purple team', 'offensive security',
        'bug bounty', 'security automation', 'devsecops',
        'cryptography engineer', 'cryptographer'
    }
    
    # Non-technical roles to explicitly reject
    NON_TECHNICAL_ROLES = {
        'grc', 'governance', 'risk', 'compliance', 'audit',
        'policy', 'privacy', 'legal', 'counsel', 'attorney',
        'sales', 'business development', 'account', 'customer success',
        'marketing', 'content', 'writer', 'communications',
        'recruiter', 'hr', 'human resources', 'talent acquisition',
        'program manager', 'project manager', 'pmo',
        'consultant' # Unless explicitly technical
    }
    
    # Strong technical indicators (tools, skills, technologies)
    TECHNICAL_KEYWORDS = {
        # Programming languages
        'python', 'golang', 'c++', 'c#', 'java', 'javascript', 'rust',
        'assembly', 'bash', 'powershell', 'ruby', 'perl',
        
        # Security tools
        'burp suite', 'metasploit', 'nmap', 'wireshark', 'ida pro',
        'ghidra', 'radare2', 'frida', 'sqlmap', 'nessus', 'openvas',
        'cobalt strike', 'empire', 'mimikatz', 'bloodhound',
        'nuclei', 'ffuf', 'gobuster', 'amass', 'subfinder',
        
        # Techniques and concepts
        'exploit development', 'binary exploitation', 'pwn',
        'reverse engineering', 'malware analysis', 'forensics',
        'network security', 'web application security', 'api security',
        'mobile security', 'ios security', 'android security',
        'cloud security', 'aws security', 'azure security', 'gcp security',
        'kubernetes security', 'container security', 'docker security',
        'vulnerability assessment', 'penetration testing', 'ethical hacking',
        'bug bounty', 'responsible disclosure', 'cve',
        'threat modeling', 'threat intelligence', 'threat hunting',
        'siem', 'soar', 'edr', 'ids', 'ips', 'waf', 'firewall',
        'cryptography', 'encryption', 'pki', 'ssl/tls',
        'authentication', 'authorization', 'oauth', 'saml', 'oidc',
        'zero trust', 'least privilege', 'defense in depth',
        
        # Frameworks and standards (when combined with technical work)
        'owasp', 'mitre att&ck', 'nist', 'cis benchmarks',
        'pci dss', 'soc 2' # Only when paired with technical implementation
    }
    
    # Red flags for non-technical roles
    NON_TECHNICAL_INDICATORS = {
        'policy development', 'framework development', 'documentation only',
        'stakeholder management', 'board reporting', 'executive communication',
        'third party risk', 'vendor assessment', 'contract review',
        'security awareness training', 'phishing simulation only',
        'compliance reporting', 'audit coordination', 'control testing',
        'non-technical', 'no coding', 'no technical', 'business focused'
    }
    
    @classmethod
    def calculate_technical_score(cls, title: str, description: str) -> float:
        """
        Calculate a technical score (0-100) for a job posting.
        Higher scores indicate more technical roles.
        """
        score = 0.0
        title_lower = title.lower()
        desc_lower = description.lower()
        combined = f"{title_lower} {desc_lower}"
        
        # Score component 1: Title match (0-30 points)
        title_score = 0
        for role in cls.TARGET_ROLES:
            if role in title_lower:
                title_score = 30
                break
        score += title_score
        
        # Score component 2: Technical keywords (0-40 points)
        technical_matches = sum(1 for keyword in cls.TECHNICAL_KEYWORDS 
                               if keyword in combined)
        tech_score = min(40, technical_matches * 2)
        score += tech_score
        
        # Score component 3: Description depth (0-15 points)
        # Longer, more detailed descriptions are usually more technical
        word_count = len(desc_lower.split())
        depth_score = min(15, word_count / 50)
        score += depth_score
        
        # Score component 4: Specific technologies mentioned (0-15 points)
        has_code = any(lang in combined for lang in 
                      ['python', 'golang', 'java', 'c++', 'javascript', 'rust'])
        has_tools = any(tool in combined for tool in 
                       ['burp', 'metasploit', 'ida', 'ghidra', 'nmap'])
        has_cloud = any(cloud in combined for cloud in 
                       ['aws', 'azure', 'gcp', 'kubernetes'])
        
        if has_code: score += 5
        if has_tools: score += 5
        if has_cloud: score += 5
        
        # Penalty component: Non-technical indicators (-50 points)
        non_tech_penalty = 0
        for indicator in cls.NON_TECHNICAL_INDICATORS:
            if indicator in combined:
                non_tech_penalty += 10
        
        for role in cls.NON_TECHNICAL_ROLES:
            if role in title_lower:
                non_tech_penalty += 25
        
        score -= non_tech_penalty
        
        # Normalize to 0-100
        return max(0, min(100, score))
    
    @classmethod
    def extract_skills(cls, title: str, description: str) -> List[str]:
        """Extract mentioned technical skills from job posting"""
        combined = f"{title} {description}".lower()
        skills = []
        
        for keyword in cls.TECHNICAL_KEYWORDS:
            if keyword in combined:
                skills.append(keyword)
        
        return list(set(skills))[:15]  # Return top 15 unique skills
    
    @classmethod
    def determine_experience_level(cls, title: str, description: str) -> str:
        """Determine experience level from job posting"""
        combined = f"{title} {description}".lower()
        
        if any(word in combined for word in ['intern', 'internship', 'trainee']):
            return 'Internship'
        elif any(word in combined for word in ['junior', 'entry level', 'entry-level', 'associate', '0-2 years']):
            return 'Junior'
        elif any(word in combined for word in ['senior', 'lead', 'principal', 'staff', '5+ years', '7+ years']):
            return 'Senior'
        elif any(word in combined for word in ['manager', 'director', 'head of', 'vp', 'chief']):
            return 'Management'
        else:
            return 'Mid-Level'
    
    @classmethod
    def is_technical_role(cls, title: str, description: str, 
                         min_score: float = 40.0) -> Tuple[bool, float]:
        """
        Determine if a role is technical enough to include.
        Returns (is_technical, score)
        """
        score = cls.calculate_technical_score(title, description)
        return score >= min_score, score


class JobCrawler:
    """
    Main crawler orchestrating job discovery, validation, and storage.
    Implements retry logic, rate limiting, and concurrent processing.
    """
    
    def __init__(self, min_technical_score: float = 40.0, 
                 max_workers: int = 5, request_delay: float = 1.0):
        """
        Initialize crawler with configuration.
        
        Args:
            min_technical_score: Minimum technical score (0-100) to accept a job
            max_workers: Number of concurrent threads for crawling
            request_delay: Delay between requests to same domain (seconds)
        """
        self.min_technical_score = min_technical_score
        self.max_workers = max_workers
        self.request_delay = request_delay
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'gzip, deflate, br',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
        
        self.jobs: List[Job] = []
        self.seen_urls: Set[str] = set()
        self.domain_last_request: Dict[str, float] = {}
        
    def _respect_rate_limit(self, url: str):
        """Enforce rate limiting per domain"""
        domain = urlparse(url).netloc
        last_request = self.domain_last_request.get(domain, 0)
        time_since = time.time() - last_request
        
        if time_since < self.request_delay:
            sleep_time = self.request_delay - time_since
            logger.debug(f"Rate limiting: sleeping {sleep_time:.2f}s for {domain}")
            time.sleep(sleep_time)
        
        self.domain_last_request[domain] = time.time()
    
    def fetch_page(self, url: str, max_retries: int = 3) -> Optional[str]:
        """Fetch page content with retries and error handling"""
        for attempt in range(max_retries):
            try:
                self._respect_rate_limit(url)
                
                response = self.session.get(url, timeout=15, allow_redirects=True)
                response.raise_for_status()
                
                return response.text
                
            except requests.exceptions.RequestException as e:
                logger.warning(f"Attempt {attempt + 1}/{max_retries} failed for {url}: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)  # Exponential backoff
                else:
                    logger.error(f"Failed to fetch {url} after {max_retries} attempts")
                    return None
    
    def parse_job_listing(self, html: str, source_url: str) -> List[Dict]:
        """
        Parse job listings from HTML.
        This is a generic parser - should be customized for specific sites.
        """
        soup = BeautifulSoup(html, 'html.parser')
        jobs = []
        
        # Common job listing patterns
        job_containers = (
            soup.find_all('div', class_=re.compile(r'job|position|listing|opening', re.I)) or
            soup.find_all('article', class_=re.compile(r'job|position', re.I)) or
            soup.find_all('li', class_=re.compile(r'job|position', re.I))
        )
        
        for container in job_containers[:50]:  # Limit to first 50 to avoid processing entire site
            try:
                # Extract title
                title_elem = (
                    container.find('h2') or 
                    container.find('h3') or 
                    container.find(class_=re.compile(r'title|name|position', re.I))
                )
                if not title_elem:
                    continue
                title = title_elem.get_text(strip=True)
                
                # Extract URL
                link_elem = container.find('a', href=True)
                if not link_elem:
                    continue
                job_url = urljoin(source_url, link_elem['href'])
                
                # Extract location (optional)
                location_elem = container.find(class_=re.compile(r'location|office|city', re.I))
                location = location_elem.get_text(strip=True) if location_elem else 'Not specified'
                
                # Extract description (what's available)
                desc_elem = container.find(class_=re.compile(r'description|summary|detail', re.I))
                description = desc_elem.get_text(strip=True) if desc_elem else container.get_text(strip=True)
                
                # Extract company (from domain if not in listing)
                company_elem = container.find(class_=re.compile(r'company|employer|organization', re.I))
                if company_elem:
                    company = company_elem.get_text(strip=True)
                else:
                    company = urlparse(source_url).netloc.replace('www.', '').split('.')[0].title()
                
                jobs.append({
                    'title': title,
                    'company': company,
                    'location': location,
                    'url': job_url,
                    'description': description[:2000],  # Limit description length
                    'source': source_url
                })
                
            except Exception as e:
                logger.debug(f"Error parsing job container: {e}")
                continue
        
        return jobs
    
    def validate_and_score_job(self, job_data: Dict) -> Optional[Job]:
        """
        Validate job against all criteria and create Job object if passes.
        Returns Job object or None if filtered out.
        """
        # Stage 1: Domain validation
        is_valid_domain, reason = DomainValidator.is_valid_domain(job_data['url'])
        if not is_valid_domain:
            logger.debug(f"Rejected (domain): {job_data['title']} - {reason}")
            return None
        
        # Stage 2: Deduplication
        if job_data['url'] in self.seen_urls:
            logger.debug(f"Rejected (duplicate): {job_data['title']}")
            return None
        
        # Stage 3: Technical scoring
        is_technical, score = JobClassifier.is_technical_role(
            job_data['title'],
            job_data['description'],
            self.min_technical_score
        )
        
        if not is_technical:
            logger.info(f"Rejected (non-technical, score={score:.1f}): {job_data['title']}")
            return None
        
        # Stage 4: Create Job object
        skills = JobClassifier.extract_skills(job_data['title'], job_data['description'])
        experience = JobClassifier.determine_experience_level(job_data['title'], job_data['description'])
        
        job = Job(
            title=job_data['title'],
            company=job_data['company'],
            location=job_data['location'],
            url=job_data['url'],
            description=job_data['description'],
            posted_date=job_data.get('posted_date'),
            source=job_data['source'],
            technical_score=score,
            skills_mentioned=skills,
            experience_level=experience,
            crawled_at=datetime.now().isoformat(),
            unique_id=''  # Will be generated in __post_init__
        )
        
        self.seen_urls.add(job_data['url'])
        logger.info(f"✓ Accepted (score={score:.1f}): {job.title} @ {job.company}")
        
        return job
    
    def crawl_url(self, url: str) -> List[Job]:
        """Crawl a single URL and return validated jobs"""
        logger.info(f"Crawling: {url}")
        
        html = self.fetch_page(url)
        if not html:
            return []
        
        job_listings = self.parse_job_listing(html, url)
        validated_jobs = []
        
        for job_data in job_listings:
            job = self.validate_and_score_job(job_data)
            if job:
                validated_jobs.append(job)
        
        return validated_jobs
    
    def crawl_urls(self, urls: List[str]) -> List[Job]:
        """Crawl multiple URLs concurrently"""
        all_jobs = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_url = {executor.submit(self.crawl_url, url): url for url in urls}
            
            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    jobs = future.result()
                    all_jobs.extend(jobs)
                except Exception as e:
                    logger.error(f"Error processing {url}: {e}")
        
        return all_jobs
    
    def save_results(self, filename: str = None):
        """Save crawled jobs to JSON file"""
        if not filename:
            filename = f"cybersec_jobs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        filepath = f"/home/claude/{filename}"
        
        # Convert jobs to dictionaries
        jobs_data = [asdict(job) for job in self.jobs]
        
        # Add metadata
        output = {
            'metadata': {
                'total_jobs': len(self.jobs),
                'crawled_at': datetime.now().isoformat(),
                'min_technical_score': self.min_technical_score,
                'urls_checked': len(self.seen_urls)
            },
            'jobs': jobs_data
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Saved {len(self.jobs)} jobs to {filepath}")
        return filepath
    
    def generate_report(self) -> str:
        """Generate a human-readable summary report"""
        if not self.jobs:
            return "No jobs found."
        
        # Group by company
        by_company = defaultdict(list)
        for job in self.jobs:
            by_company[job.company].append(job)
        
        # Group by experience level
        by_level = defaultdict(list)
        for job in self.jobs:
            by_level[job.experience_level].append(job)
        
        # Top skills
        all_skills = []
        for job in self.jobs:
            all_skills.extend(job.skills_mentioned)
        skill_counts = defaultdict(int)
        for skill in all_skills:
            skill_counts[skill] += 1
        top_skills = sorted(skill_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        report = f"""
{'='*80}
CYBERSECURITY JOB CRAWL REPORT
{'='*80}

SUMMARY
-------
Total Jobs Found: {len(self.jobs)}
Unique Companies: {len(by_company)}
Average Technical Score: {sum(j.technical_score for j in self.jobs) / len(self.jobs):.1f}
Crawl Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

BREAKDOWN BY EXPERIENCE LEVEL
------------------------------
"""
        for level in ['Internship', 'Junior', 'Mid-Level', 'Senior', 'Management']:
            count = len(by_level[level])
            if count > 0:
                report += f"{level:15s}: {count:3d} jobs\n"
        
        report += f"""
TOP COMPANIES (by job count)
----------------------------
"""
        top_companies = sorted(by_company.items(), key=lambda x: len(x[1]), reverse=True)[:10]
        for company, jobs in top_companies:
            report += f"{company:30s}: {len(jobs):2d} jobs\n"
        
        report += f"""
TOP SKILLS MENTIONED
--------------------
"""
        for skill, count in top_skills:
            report += f"{skill:30s}: {count:3d} times\n"
        
        report += f"""
HIGH-SCORING JOBS (Technical Score >= 70)
-----------------------------------------
"""
        high_scorers = sorted(
            [j for j in self.jobs if j.technical_score >= 70],
            key=lambda x: x.technical_score,
            reverse=True
        )[:15]
        
        for job in high_scorers:
            report += f"\n[{job.technical_score:.0f}] {job.title}\n"
            report += f"    Company: {job.company} | Location: {job.location}\n"
            report += f"    Level: {job.experience_level} | Skills: {', '.join(job.skills_mentioned[:5])}\n"
            report += f"    URL: {job.url}\n"
        
        report += f"\n{'='*80}\n"
        
        return report


def get_seed_urls() -> List[str]:
    """
    Generate seed URLs for crawling.
    Mix of whitelisted portals and top company career pages.
    """
    seed_urls = [
        # Cybersecurity-specific portals
        'https://www.cybersecurityjobs.com/jobs/',
        'https://infosec-jobs.com/',
        
        # Tech job boards (whitelisted)
        'https://wellfound.com/role/security-engineer',
        'https://wellfound.com/role/penetration-tester',
        
        # Top security companies
        'https://www.crowdstrike.com/careers/',
        'https://www.paloaltonetworks.com/company/careers',
        'https://www.fortinet.com/careers',
        'https://www.checkpoint.com/careers/',
        'https://www.zscaler.com/careers',
        'https://www.rapid7.com/careers/',
        'https://www.tenable.com/careers',
        'https://www.qualys.com/company/careers/',
        'https://www.sentinelone.com/careers/',
        'https://www.darktrace.com/careers',
        
        # Big tech security teams
        'https://www.google.com/about/careers/applications/',
        'https://www.metacareers.com/jobs/',
        'https://careers.microsoft.com/',
        'https://www.amazon.jobs/en/search?base_query=security',
        'https://jobs.apple.com/en-us/search?team=apps-and-frameworks-SFTWR-AF+information-systems-and-technology-CORP-ISTECH+security-and-privacy-SFTWR-SEC',
        
        # Cloud providers
        'https://aws.amazon.com/careers/security/',
        'https://careers.microsoft.com/professionals/us/en/c/security-jobs',
        
        # Financial institutions
        'https://careers.jpmorgan.com/global/en/search-results?keywords=security',
        'https://www.goldmansachs.com/careers/',
        
        # Defense contractors
        'https://www.lockheedmartinjobs.com/search-jobs',
        'https://careers.boozallen.com/jobs',
    ]
    
    return seed_urls


def main():
    """Main execution function"""
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                   ELITE CYBERSECURITY JOB CRAWLER v2.0                       ║
║                                                                              ║
║  Filters: Technical roles only | No GRC | Company career pages only         ║
║  Targets: Security Engineer, VAPT, Pentester, Security Analyst              ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)
    
    # Initialize crawler with strict technical requirements
    crawler = JobCrawler(
        min_technical_score=40.0,  # Minimum 40/100 technical score
        max_workers=5,              # 5 concurrent threads
        request_delay=1.0           # 1 second between requests to same domain
    )
    
    # Get seed URLs
    seed_urls = get_seed_urls()
    logger.info(f"Starting crawl with {len(seed_urls)} seed URLs")
    
    # Crawl all URLs
    print("\n🔍 Phase 1: Crawling job sources...")
    jobs = crawler.crawl_urls(seed_urls)
    crawler.jobs = jobs
    
    # Save results
    print("\n💾 Phase 2: Saving results...")
    json_file = crawler.save_results()
    
    # Generate report
    print("\n📊 Phase 3: Generating report...")
    report = crawler.generate_report()
    print(report)
    
    # Save report
    report_file = f"/home/claude/job_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f"\n✅ Crawl complete!")
    print(f"   JSON data: {json_file}")
    print(f"   Report: {report_file}")
    print(f"   Total jobs: {len(crawler.jobs)}")
    
    return crawler.jobs


if __name__ == "__main__":
    try:
        jobs = main()
    except KeyboardInterrupt:
        logger.info("Crawl interrupted by user")
        print("\n\n⚠️  Crawl interrupted")
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        print(f"\n\n❌ Fatal error: {e}")
